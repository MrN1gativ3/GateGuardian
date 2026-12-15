#include "rule_event.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define GG_COOLDOWN_NS (30ULL * 1000000000ULL)
#define GG_MAX_EVALUATED_STRING 4353u

struct gg_suppression_entry {
    bool used;
    uint32_t rule_index;
    uint64_t object_hash;
    uint64_t timestamp;
};

static const enum gg_field_id sequence_object_fields[] = {
    GG_FIELD_ACTOR, GG_FIELD_FILE, GG_FIELD_EXECUTABLE,
    GG_FIELD_PARENT, GG_FIELD_TARGET,
};

struct gg_sequence_candidate {
    bool used;
    uint32_t rule_index;
    uint8_t step_index;
    uint8_t source;
    uint8_t object_mask;
    bool operation_complete;
    uint32_t operation_mask;
    uint64_t timestamp;
    uint64_t observation_id;
    struct gg_object_key objects[5];
    bool has_memory_region;
    bool resets_on_exec;
    struct gg_memory_range memory_region;
    uint8_t evidence_count;
    uint32_t evidence[GG_MATCH_MAX_CONDITIONS];
};

struct evaluation {
    const struct gg_rule_image *image;
    const struct gg_compiled_expression *nodes;
    const struct gg_event_view *event;
    struct gg_engine *engine;
    struct gg_rule_match *match;
    bool local_only;
};

static const struct gg_compiled_rule *image_rules(const struct gg_rule_image *image)
{
    return (const void *)((const uint8_t *)image + image->rules_offset);
}

static const struct gg_compiled_step *image_steps(const struct gg_rule_image *image)
{
    return (const void *)((const uint8_t *)image + image->steps_offset);
}

static const struct gg_compiled_expression *image_nodes(const struct gg_rule_image *image)
{
    return (const void *)((const uint8_t *)image + image->nodes_offset);
}

static struct gg_event_value unavailable(enum gg_value_type type)
{
    return (struct gg_event_value){.type = type};
}

static struct gg_event_value boolean_value(bool value)
{
    return (struct gg_event_value){
        .type = GG_VALUE_BOOL, .available = true, .boolean = value,
    };
}

static bool string_equal(struct gg_string_view left, struct gg_string_view right)
{
    return left.size == right.size &&
           memcmp(left.data, right.data, left.size) == 0;
}

static bool string_contains(struct gg_string_view text,
                            struct gg_string_view needle)
{
    size_t index;
    if (!needle.size)
        return true;
    if (needle.size > text.size)
        return false;
    for (index = 0; index <= text.size - needle.size; index++)
        if (memcmp(text.data + index, needle.data, needle.size) == 0)
            return true;
    return false;
}

static bool wildcard_match(struct gg_string_view text,
                           struct gg_string_view pattern)
{
    bool previous[GG_MAX_EVALUATED_STRING + 1] = {true};
    bool current[GG_MAX_EVALUATED_STRING + 1];
    size_t pattern_index, text_index;

    if (text.size > GG_MAX_EVALUATED_STRING)
        return false;
    for (pattern_index = 0; pattern_index < pattern.size; pattern_index++) {
        uint8_t token = pattern.data[pattern_index];
        memset(current, 0, (text.size + 1) * sizeof(*current));
        if (token == '\\' && pattern_index + 1 < pattern.size)
            token = pattern.data[++pattern_index];
        else if (token == '*') {
            current[0] = previous[0];
            for (text_index = 1; text_index <= text.size; text_index++)
                current[text_index] = previous[text_index] ||
                    current[text_index - 1];
            memcpy(previous, current,
                   (text.size + 1) * sizeof(*previous));
            continue;
        }
        for (text_index = 1; text_index <= text.size; text_index++) {
            current[text_index] = previous[text_index - 1] &&
                                  text.data[text_index - 1] == token;
        }
        memcpy(previous, current, (text.size + 1) * sizeof(*previous));
    }
    return previous[text.size];
}

static bool path_under(struct gg_string_view path, struct gg_string_view parent)
{
    if (!parent.size || parent.size > path.size ||
        memcmp(path.data, parent.data, parent.size) != 0)
        return false;
    if (path.size == parent.size || parent.data[parent.size - 1] == '/')
        return true;
    return path.data[parent.size] == '/';
}

static bool object_equal(struct gg_object_key left, struct gg_object_key right)
{
    return left.first == right.first && left.second == right.second;
}

static bool ip_equal(const struct gg_ip_value *left,
                     const struct gg_ip_value *right)
{
    size_t size = left->family == 4 ? 4 : 16;
    return left->family == right->family &&
           memcmp(left->bytes, right->bytes, size) == 0;
}

static bool ip_in_cidr(const struct gg_ip_value *address,
                       const struct gg_ip_value *network)
{
    unsigned full_bytes, remaining_bits;
    uint8_t mask;
    if (address->family != network->family)
        return false;
    full_bytes = network->prefix / 8;
    remaining_bits = network->prefix % 8;
    if (full_bytes && memcmp(address->bytes, network->bytes, full_bytes) != 0)
        return false;
    if (!remaining_bits)
        return true;
    mask = (uint8_t)(0xffu << (8 - remaining_bits));
    return (address->bytes[full_bytes] & mask) ==
           (network->bytes[full_bytes] & mask);
}

static bool range_overlaps(struct gg_memory_range left,
                           struct gg_memory_range right)
{
    uint64_t left_end = left.start > UINT64_MAX - left.length ?
                        UINT64_MAX : left.start + left.length;
    uint64_t right_end = right.start > UINT64_MAX - right.length ?
                         UINT64_MAX : right.start + right.length;
    return left.start < right_end && right.start < left_end;
}

static bool range_within(struct gg_memory_range inner,
                         struct gg_memory_range outer)
{
    return inner.length && outer.length && inner.start >= outer.start &&
           inner.start - outer.start <= outer.length &&
           inner.length <= outer.length - (inner.start - outer.start);
}

static struct gg_event_value evaluate(struct evaluation *evaluation,
                                      uint32_t node_index);

static struct gg_event_value literal_value(
    const struct evaluation *evaluation,
    const struct gg_compiled_expression *node)
{
    struct gg_event_value value = {.type = node->type, .available = true};
    if (node->type == GG_VALUE_STRING || node->type == GG_VALUE_PATH) {
        value.string = (struct gg_string_view){
            (const uint8_t *)evaluation->image + node->value_offset,
            node->value_size,
        };
    } else if (node->type == GG_VALUE_INTEGER) {
        value.integer = node->integer;
    } else if (node->type == GG_VALUE_BOOL) {
        value.boolean = node->integer != 0;
    } else if (node->type == GG_VALUE_IP || node->type == GG_VALUE_CIDR) {
        memcpy(value.ip.bytes, node->ip, sizeof(value.ip.bytes));
        value.ip.family = node->ip_family;
        value.ip.prefix = node->ip_prefix;
    }
    return value;
}

static void add_evidence(struct evaluation *evaluation,
                         const struct gg_compiled_expression *node)
{
    if (evaluation->match->condition_count < GG_MATCH_MAX_CONDITIONS) {
        size_t index = evaluation->match->condition_count++;
        evaluation->match->condition_indexes[index] =
            (uint32_t)(node - evaluation->nodes);
        evaluation->match->conditions[index] = node->location;
    }
}

static struct gg_event_value compare_values(
    struct evaluation *evaluation,
    const struct gg_compiled_expression *node,
    struct gg_event_value left, struct gg_event_value right)
{
    bool result = false;
    size_t index;

    if (!left.available || !right.available) {
        evaluation->engine->totals.unavailable++;
        return unavailable(GG_VALUE_BOOL);
    }
    switch (node->operator) {
    case GG_OPERATOR_EQUAL:
    case GG_OPERATOR_NOT_EQUAL:
        if (left.type == GG_VALUE_STRING || left.type == GG_VALUE_PATH)
            result = string_equal(left.string, right.string);
        else if (left.type == GG_VALUE_INTEGER)
            result = left.integer == right.integer;
        else if (left.type == GG_VALUE_BOOL)
            result = left.boolean == right.boolean;
        else if (left.type == GG_VALUE_IP)
            result = ip_equal(&left.ip, &right.ip);
        else if (left.type == GG_VALUE_PROCESS_OBJECT ||
                 left.type == GG_VALUE_FILE_OBJECT)
            result = object_equal(left.object, right.object);
        if (node->operator == GG_OPERATOR_NOT_EQUAL)
            result = !result;
        break;
    case GG_OPERATOR_LESS: result = left.integer < right.integer; break;
    case GG_OPERATOR_LESS_EQUAL: result = left.integer <= right.integer; break;
    case GG_OPERATOR_GREATER: result = left.integer > right.integer; break;
    case GG_OPERATOR_GREATER_EQUAL: result = left.integer >= right.integer; break;
    case GG_OPERATOR_CONTAINS:
        if (left.type == GG_VALUE_LIST) {
            for (index = 0; index < left.strings.count && !result; index++)
                result = string_equal(left.strings.items[index], right.string);
        } else {
            result = string_contains(left.string, right.string);
        }
        break;
    case GG_OPERATOR_STARTS_WITH:
        result = right.string.size <= left.string.size &&
                 memcmp(left.string.data, right.string.data,
                        right.string.size) == 0;
        break;
    case GG_OPERATOR_ENDS_WITH:
        result = right.string.size <= left.string.size &&
                 memcmp(left.string.data + left.string.size - right.string.size,
                        right.string.data, right.string.size) == 0;
        break;
    case GG_OPERATOR_MATCHES:
        result = wildcard_match(left.string, right.string);
        break;
    case GG_OPERATOR_UNDER:
        result = path_under(left.string, right.string);
        break;
    case GG_OPERATOR_OVERLAPS:
        result = range_overlaps(left.range, right.range);
        break;
    case GG_OPERATOR_WITHIN:
        result = range_within(left.range, right.range);
        break;
    default:
        evaluation->engine->totals.evaluation_errors++;
        return unavailable(GG_VALUE_BOOL);
    }
    if (result)
        add_evidence(evaluation, node);
    return boolean_value(result);
}

static struct gg_event_value evaluate_in(
    struct evaluation *evaluation,
    const struct gg_compiled_expression *node,
    struct gg_event_value left)
{
    const struct gg_compiled_expression *right =
        &evaluation->nodes[node->right];
    bool result = false;
    uint32_t index;

    if (!left.available) {
        evaluation->engine->totals.unavailable++;
        return unavailable(GG_VALUE_BOOL);
    }
    if (right->type == GG_VALUE_CIDR) {
        struct gg_event_value network = literal_value(evaluation, right);
        result = ip_in_cidr(&left.ip, &network.ip);
    } else if (right->type == GG_VALUE_LIST) {
        for (index = 0; index < right->item_count && !result; index++) {
            struct gg_event_value item = evaluate(
                evaluation, right->first_item + index);
            if (left.type == GG_VALUE_STRING || left.type == GG_VALUE_PATH)
                result = string_equal(left.string, item.string);
            else if (left.type == GG_VALUE_INTEGER)
                result = left.integer == item.integer;
            else if (left.type == GG_VALUE_IP && item.type == GG_VALUE_CIDR)
                result = ip_in_cidr(&left.ip, &item.ip);
        }
    }
    if (result)
        add_evidence(evaluation, node);
    return boolean_value(result);
}

static struct gg_event_value evaluate(struct evaluation *evaluation,
                                      uint32_t node_index)
{
    const struct gg_compiled_expression *node;
    struct gg_event_value left, right;
    size_t evidence_before;

    if (node_index >= evaluation->image->node_count) {
        evaluation->engine->totals.evaluation_errors++;
        return unavailable(GG_VALUE_INVALID);
    }
    node = &evaluation->nodes[node_index];
    switch (node->kind) {
    case GG_EXPRESSION_LITERAL:
        return literal_value(evaluation, node);
    case GG_EXPRESSION_FIELD:
        if (node->field_id >= GG_FIELD_COUNT ||
            !evaluation->event->values[node->field_id].available) {
            evaluation->engine->totals.unavailable++;
            return unavailable(node->type);
        }
        if (node->type == GG_VALUE_BOOL &&
            evaluation->event->values[node->field_id].boolean)
            add_evidence(evaluation, node);
        return evaluation->event->values[node->field_id];
    case GG_EXPRESSION_EXISTS:
        left = evaluate(evaluation, node->left);
        return boolean_value(left.available);
    case GG_EXPRESSION_UNARY:
        left = evaluate(evaluation, node->left);
        if (!left.available && node->operator == GG_OPERATOR_EXCLUDE_NOT)
            return boolean_value(true);
        if (!left.available)
            return unavailable(GG_VALUE_BOOL);
        if (left.boolean)
            return boolean_value(false);
        add_evidence(evaluation, node);
        return boolean_value(true);
    case GG_EXPRESSION_BINARY:
        /* Cross-step relationships are checked after local event filtering.
         * The compiler only permits positive typed joins under AND. */
        if (evaluation->local_only &&
            (node->operator == GG_OPERATOR_EQUAL ||
             node->operator == GG_OPERATOR_OVERLAPS ||
             node->operator == GG_OPERATOR_WITHIN) &&
            (evaluation->nodes[node->left].kind == GG_EXPRESSION_REFERENCE ||
             evaluation->nodes[node->right].kind == GG_EXPRESSION_REFERENCE))
            return boolean_value(true);
        evidence_before = evaluation->match->condition_count;
        left = evaluate(evaluation, node->left);
        /* Missing values use Kleene three-valued logic: false dominates AND,
         * true dominates OR, and NOT preserves unavailable. */
        if (node->operator == GG_OPERATOR_AND) {
            right = evaluate(evaluation, node->right);
            if ((left.available && !left.boolean) ||
                (right.available && !right.boolean)) {
                evaluation->match->condition_count = evidence_before;
                return boolean_value(false);
            }
            if (!left.available || !right.available) {
                evaluation->match->condition_count = evidence_before;
                return unavailable(GG_VALUE_BOOL);
            }
            return boolean_value(true);
        }
        if (node->operator == GG_OPERATOR_OR) {
            if (left.available && left.boolean)
                return left;
            evaluation->match->condition_count = evidence_before;
            right = evaluate(evaluation, node->right);
            if (right.available && right.boolean)
                return right;
            if (!left.available || !right.available)
                return unavailable(GG_VALUE_BOOL);
            return boolean_value(false);
        }
        if (node->operator == GG_OPERATOR_IN)
            return evaluate_in(evaluation, node, left);
        right = evaluate(evaluation, node->right);
        return compare_values(evaluation, node, left, right);
    default:
        evaluation->engine->totals.evaluation_errors++;
        return unavailable(GG_VALUE_INVALID);
    }
}

static uint64_t mix_hash(uint64_t hash, uint64_t value)
{
    hash ^= value + 0x9e3779b97f4a7c15ULL + (hash << 6) + (hash >> 2);
    return hash;
}

static uint64_t event_object_hash(const struct gg_event_view *event)
{
    static const enum gg_field_id objects[] = {
        GG_FIELD_ACTOR, GG_FIELD_FILE, GG_FIELD_EXECUTABLE,
        GG_FIELD_PARENT, GG_FIELD_TARGET,
    };
    uint64_t hash = 0xcbf29ce484222325ULL;
    size_t index;
    for (index = 0; index < sizeof(objects) / sizeof(objects[0]); index++) {
        const struct gg_event_value *value = &event->values[objects[index]];
        if (!value->available)
            continue;
        hash = mix_hash(hash, objects[index]);
        hash = mix_hash(hash, value->object.first);
        hash = mix_hash(hash, value->object.second);
    }
    return hash;
}

static bool cooldown_suppresses_hash(struct gg_engine *engine,
                                     uint32_t rule_index, uint64_t hash,
                                     uint64_t timestamp)
{
    size_t index, replacement = 0;
    uint64_t oldest = UINT64_MAX;
    struct gg_suppression_entry *entry;

    /* The fixed table makes alert suppression memory use independent of event
     * rate. When full, replace the oldest observation deterministically. */
    for (index = 0; index < engine->suppression_capacity; index++) {
        entry = &engine->suppression[index];
        if (entry->used && entry->rule_index == rule_index &&
            entry->object_hash == hash) {
            if (timestamp <= entry->timestamp ||
                timestamp - entry->timestamp < GG_COOLDOWN_NS)
                return true;
            entry->timestamp = timestamp;
            return false;
        }
        if (!entry->used) {
            replacement = index;
            break;
        }
        if (entry->timestamp < oldest) {
            oldest = entry->timestamp;
            replacement = index;
        }
    }
    entry = &engine->suppression[replacement];
    *entry = (struct gg_suppression_entry){
        .used = true, .rule_index = rule_index,
        .object_hash = hash, .timestamp = timestamp,
    };
    return false;
}

static bool cooldown_suppresses(struct gg_engine *engine, uint32_t rule_index,
                                const struct gg_event_view *event)
{
    return cooldown_suppresses_hash(engine, rule_index,
                                    event_object_hash(event), event->timestamp);
}

static int sequence_object_index(enum gg_field_id field)
{
    size_t index;
    for (index = 0; index < sizeof(sequence_object_fields) /
                                sizeof(sequence_object_fields[0]); index++)
        if (sequence_object_fields[index] == field)
            return (int)index;
    return -1;
}

static bool candidate_object(const struct gg_sequence_candidate *candidate,
                             enum gg_field_id field,
                             struct gg_object_key *object)
{
    int index = sequence_object_index(field);
    if (index < 0 || !(candidate->object_mask & (1u << index)))
        return false;
    *object = candidate->objects[index];
    return true;
}

static void fill_candidate(struct gg_sequence_candidate *candidate,
                           uint32_t rule_index, uint8_t step_index,
                           uint64_t observation_id,
                           const struct gg_event_view *event,
                           const struct gg_rule_match *local_match)
{
    size_t index;
    memset(candidate, 0, sizeof(*candidate));
    candidate->used = true;
    candidate->rule_index = rule_index;
    candidate->step_index = step_index;
    candidate->source = (uint8_t)event->source;
    candidate->timestamp = event->timestamp;
    candidate->observation_id = observation_id;
    for (index = 0; index < sizeof(sequence_object_fields) /
                                sizeof(sequence_object_fields[0]); index++) {
        const struct gg_event_value *value =
            &event->values[sequence_object_fields[index]];
        if (!value->available)
            continue;
        candidate->object_mask |= (uint8_t)(1u << index);
        candidate->objects[index] = value->object;
    }
    if (event->values[GG_FIELD_MEMORY_REGION].available) {
        candidate->has_memory_region = true;
        candidate->resets_on_exec = true;
        candidate->memory_region = event->values[GG_FIELD_MEMORY_REGION].range;
    }
    if (event->values[GG_FIELD_PROCESS_EXECUTABLE_MEMORY_BACKED].available &&
        event->values[GG_FIELD_PROCESS_EXECUTABLE_MEMORY_BACKED].boolean &&
        event->values[GG_FIELD_PROCESS_EXECUTABLE_UNLINKED].available &&
        event->values[GG_FIELD_PROCESS_EXECUTABLE_UNLINKED].boolean)
        candidate->resets_on_exec = true;
    candidate->evidence_count = (uint8_t)local_match->condition_count;
    memcpy(candidate->evidence, local_match->condition_indexes,
           local_match->condition_count * sizeof(candidate->evidence[0]));
}

static bool same_candidate(const struct gg_sequence_candidate *left,
                           const struct gg_sequence_candidate *right)
{
    return left->used && left->rule_index == right->rule_index &&
           left->step_index == right->step_index &&
           left->source == right->source &&
           left->timestamp == right->timestamp &&
           left->observation_id == right->observation_id &&
           left->object_mask == right->object_mask &&
           left->operation_complete == right->operation_complete &&
           left->operation_mask == right->operation_mask &&
           memcmp(left->objects, right->objects, sizeof(left->objects)) == 0 &&
           left->has_memory_region == right->has_memory_region &&
           left->resets_on_exec == right->resets_on_exec &&
           (!left->has_memory_region ||
            (left->memory_region.start == right->memory_region.start &&
             left->memory_region.length == right->memory_region.length));
}

static bool same_observation(const struct gg_sequence_candidate *left,
                             const struct gg_sequence_candidate *right)
{
    return left->observation_id == right->observation_id;
}

static bool candidate_objects_equal(const struct gg_sequence_candidate *left,
                                    enum gg_field_id left_field,
                                    const struct gg_sequence_candidate *right,
                                    enum gg_field_id right_field)
{
    struct gg_object_key left_object, right_object;
    return candidate_object(left, left_field, &left_object) &&
           candidate_object(right, right_field, &right_object) &&
           object_equal(left_object, right_object);
}

/* Adjacent stages use stable process, lineage, and filesystem identities. */
static bool candidates_related(const struct gg_sequence_candidate *left,
                               const struct gg_sequence_candidate *right)
{
    return candidate_objects_equal(left, GG_FIELD_ACTOR,
                                   right, GG_FIELD_ACTOR) ||
           candidate_objects_equal(left, GG_FIELD_FILE,
                                   right, GG_FIELD_FILE) ||
           candidate_objects_equal(left, GG_FIELD_FILE,
                                   right, GG_FIELD_EXECUTABLE) ||
           candidate_objects_equal(left, GG_FIELD_EXECUTABLE,
                                   right, GG_FIELD_FILE) ||
           candidate_objects_equal(left, GG_FIELD_ACTOR,
                                   right, GG_FIELD_PARENT) ||
           candidate_objects_equal(left, GG_FIELD_PARENT,
                                   right, GG_FIELD_ACTOR);
}

static bool candidates_same_context(const struct gg_sequence_candidate *left,
                                    const struct gg_sequence_candidate *right)
{
    struct gg_object_key unused;
    if (candidate_object(left, GG_FIELD_FILE, &unused) &&
        candidate_object(right, GG_FIELD_FILE, &unused))
        return candidate_objects_equal(left, GG_FIELD_FILE,
                                       right, GG_FIELD_FILE);
    if (candidate_object(left, GG_FIELD_EXECUTABLE, &unused) &&
        candidate_object(right, GG_FIELD_EXECUTABLE, &unused))
        return candidate_objects_equal(left, GG_FIELD_EXECUTABLE,
                                       right, GG_FIELD_EXECUTABLE);
    return candidate_objects_equal(left, GG_FIELD_ACTOR,
                                   right, GG_FIELD_ACTOR);
}

static uint32_t event_operation_bit(const struct gg_event_view *event)
{
    static const char *const file[] = {
        "open", "read", "write", "create", "delete", "rename", "link",
        "symlink", "mkdir", "rmdir", "chmod", "chown", "truncate",
    };
    static const char *const process[] = {
        "fork", "exec", "exit", "ptrace", "process_vm_write", "mmap",
        "mprotect", "pkey_mprotect", "munmap",
    };
    static const char *const network[] = {"connect", "bind", "accept"};
    const char *const *names;
    size_t count, index;
    const struct gg_event_value *operation =
        &event->values[GG_FIELD_EVENT_OPERATION];

    if (!operation->available)
        return 0;
    if (event->source == GG_SOURCE_FILE) {
        names = file;
        count = sizeof(file) / sizeof(file[0]);
    } else if (event->source == GG_SOURCE_PROCESS) {
        names = process;
        count = sizeof(process) / sizeof(process[0]);
    } else {
        names = network;
        count = sizeof(network) / sizeof(network[0]);
    }
    for (index = 0; index < count; index++) {
        struct gg_string_view value = {
            (const uint8_t *)names[index], strlen(names[index])
        };
        if (string_equal(operation->string, value))
            return 1u << index;
    }
    return 0;
}

static void add_candidate_evidence(struct gg_sequence_candidate *candidate,
                                   uint32_t node_index)
{
    size_t index;
    for (index = 0; index < candidate->evidence_count; index++)
        if (candidate->evidence[index] == node_index)
            return;
    if (candidate->evidence_count < GG_MATCH_MAX_CONDITIONS)
        candidate->evidence[candidate->evidence_count++] = node_index;
}

static void expire_sequence_candidates(struct gg_engine *engine,
                                       const struct gg_compiled_rule *rules)
{
    size_t index;
    for (index = 0; index < engine->sequence_capacity; index++) {
        struct gg_sequence_candidate *candidate = &engine->sequence[index];
        uint64_t window;
        if (!candidate->used || candidate->rule_index >= engine->image->rule_count)
            continue;
        window = rules[candidate->rule_index].window_ns;
        if (engine->sequence_watermark > window &&
            candidate->timestamp < engine->sequence_watermark - window) {
            candidate->used = false;
            engine->totals.sequence_expired++;
        }
    }
}

static struct gg_sequence_candidate *store_sequence_candidate(
    struct gg_engine *engine, const struct gg_sequence_candidate *candidate)
{
    size_t index, free_slot = SIZE_MAX, oldest = SIZE_MAX;
    size_t rule_oldest = SIZE_MAX, rule_count = 0;
    uint64_t oldest_time = UINT64_MAX, rule_oldest_time = UINT64_MAX;

    for (index = 0; index < engine->sequence_capacity; index++) {
        struct gg_sequence_candidate *entry = &engine->sequence[index];
        if (same_candidate(entry, candidate))
            return entry;
        if (!entry->used) {
            if (free_slot == SIZE_MAX)
                free_slot = index;
            continue;
        }
        if (entry->timestamp < oldest_time) {
            oldest_time = entry->timestamp;
            oldest = index;
        }
        if (entry->rule_index == candidate->rule_index) {
            rule_count++;
            if (entry->timestamp < rule_oldest_time) {
                rule_oldest_time = entry->timestamp;
                rule_oldest = index;
            }
        }
    }
    if (rule_count >= GG_SEQUENCE_PER_RULE_CAPACITY)
        index = rule_oldest;
    else if (free_slot != SIZE_MAX)
        index = free_slot;
    else
        index = oldest;
    if (index == SIZE_MAX)
        return NULL;
    if (engine->sequence[index].used) {
        const struct gg_sequence_candidate *evicted = &engine->sequence[index];
        engine->totals.sequence_evicted++;
        engine->sequence_evictions_by_stage[evicted->rule_index][evicted->step_index]++;
    }
    engine->sequence[index] = *candidate;
    return &engine->sequence[index];
}

static struct gg_sequence_candidate *accumulate_operations(
    struct gg_engine *engine, struct gg_sequence_candidate *candidate,
    const struct gg_event_view *event, uint32_t required_mask)
{
    size_t index, evidence;

    candidate->operation_mask = event_operation_bit(event);
    candidate->operation_complete = !required_mask ||
        (candidate->operation_mask & required_mask) == required_mask;
    if (!required_mask)
        return store_sequence_candidate(engine, candidate);

    for (index = 0; index < engine->sequence_capacity; index++) {
        struct gg_sequence_candidate *stored = &engine->sequence[index];
        if (!stored->used || stored->operation_complete ||
            stored->rule_index != candidate->rule_index ||
            stored->step_index != candidate->step_index ||
            !candidates_same_context(stored, candidate))
            continue;
        stored->operation_mask |= candidate->operation_mask;
        stored->timestamp = candidate->timestamp;
        stored->observation_id = candidate->observation_id;
        for (evidence = 0; evidence < candidate->evidence_count; evidence++)
            add_candidate_evidence(stored, candidate->evidence[evidence]);
        stored->operation_complete =
            (stored->operation_mask & required_mask) == required_mask;
        return stored;
    }
    return store_sequence_candidate(engine, candidate);
}

static bool sequence_joins_match(
    const struct gg_compiled_expression *nodes, uint32_t node_index,
    struct gg_sequence_candidate *current,
    struct gg_sequence_candidate *const selected[GG_MAX_RULE_STEPS])
{
    const struct gg_compiled_expression *node = &nodes[node_index];
    const struct gg_compiled_expression *left, *right, *reference, *field;
    const struct gg_sequence_candidate *prior;
    struct gg_object_key current_object, prior_object;

    if (node->kind != GG_EXPRESSION_BINARY)
        return true;
    if (node->operator == GG_OPERATOR_AND)
        return sequence_joins_match(nodes, node->left, current, selected) &&
               sequence_joins_match(nodes, node->right, current, selected);
    if (node->operator != GG_OPERATOR_EQUAL &&
        node->operator != GG_OPERATOR_OVERLAPS &&
        node->operator != GG_OPERATOR_WITHIN)
        return true;
    left = &nodes[node->left];
    right = &nodes[node->right];
    if (left->kind == GG_EXPRESSION_REFERENCE) {
        reference = left;
        field = right;
    } else if (right->kind == GG_EXPRESSION_REFERENCE) {
        reference = right;
        field = left;
    } else {
        return true;
    }
    if (field->kind != GG_EXPRESSION_FIELD ||
        reference->reference_step >= GG_MAX_RULE_STEPS)
        return false;
    prior = selected[reference->reference_step];
    if (!prior)
        return false;
    if (node->operator == GG_OPERATOR_OVERLAPS ||
        node->operator == GG_OPERATOR_WITHIN) {
        if (field->field_id != GG_FIELD_MEMORY_REGION ||
            reference->field_id != GG_FIELD_MEMORY_REGION ||
            !current->has_memory_region || !prior->has_memory_region)
            return false;
        if (node->operator == GG_OPERATOR_OVERLAPS) {
            if (!range_overlaps(current->memory_region, prior->memory_region))
                return false;
        } else if (left->kind == GG_EXPRESSION_REFERENCE) {
            if (!range_within(prior->memory_region, current->memory_region))
                return false;
        } else if (!range_within(current->memory_region, prior->memory_region)) {
            return false;
        }
    } else if (!candidate_object(current, (enum gg_field_id)field->field_id,
                                 &current_object) ||
               !candidate_object(prior,
                                 (enum gg_field_id)reference->field_id,
                                 &prior_object) ||
               !object_equal(current_object, prior_object)) {
        return false;
    }
    add_candidate_evidence(current, node_index);
    return true;
}

struct sequence_search {
    struct gg_engine *engine;
    const struct gg_compiled_rule *rule;
    const struct gg_compiled_step *steps;
    const struct gg_compiled_expression *nodes;
    uint32_t rule_index;
    struct gg_sequence_candidate *inserted;
    struct gg_sequence_candidate *selected[GG_MAX_RULE_STEPS];
    const struct gg_event_view *event;
    gg_match_fn callback;
    void *context;
    size_t examined;
    int emitted;
    bool finished;
};

static uint64_t sequence_hash(const struct sequence_search *search)
{
    uint64_t hash = 0xcbf29ce484222325ULL;
    size_t step, object;
    for (step = 0; step < search->rule->step_count; step++) {
        const struct gg_sequence_candidate *candidate = search->selected[step];
        for (object = 0; object < sizeof(sequence_object_fields) /
                                      sizeof(sequence_object_fields[0]); object++) {
            if (!(candidate->object_mask & (1u << object)))
                continue;
            hash = mix_hash(hash, sequence_object_fields[object]);
            hash = mix_hash(hash, candidate->objects[object].first);
            hash = mix_hash(hash, candidate->objects[object].second);
        }
        if (candidate->has_memory_region) {
            hash = mix_hash(hash, GG_FIELD_MEMORY_REGION);
            hash = mix_hash(hash, candidate->memory_region.start);
            hash = mix_hash(hash, candidate->memory_region.length);
        }
    }
    return hash;
}

static void emit_sequence(struct sequence_search *search)
{
    struct gg_rule_match match = {0};
    uint64_t latest = search->selected[search->rule->step_count - 1]->timestamp;
    size_t index, evidence;

    if (cooldown_suppresses_hash(search->engine, search->rule_index,
                                 sequence_hash(search), latest)) {
        search->engine->totals.suppressed++;
        search->finished = true;
        return;
    }
    match.identifier = (const uint8_t *)search->engine->image +
                       search->rule->identifier_offset;
    match.identifier_size = search->rule->identifier_size;
    match.metadata_id = (const uint8_t *)search->engine->image +
                        search->rule->metadata_id_offset;
    match.metadata_id_size = search->rule->metadata_id_size;
    match.author = (const uint8_t *)search->engine->image +
                   search->rule->author_offset;
    match.author_size = search->rule->author_size;
    if (search->rule->mitre_size) {
        match.mitre = (const uint8_t *)search->engine->image + search->rule->mitre_offset;
        match.mitre_size = search->rule->mitre_size;
    }
    match.severity = (enum gg_severity)search->rule->severity;
    match.confidence = (enum gg_confidence)search->rule->confidence;
    match.actions = search->rule->actions;
    match.event = search->event;
    match.sequence_step_count = search->rule->step_count;
    for (index = 0; index < search->rule->step_count; index++) {
        const struct gg_sequence_candidate *candidate = search->selected[index];
        match.sequence_timestamps[index] = search->selected[index]->timestamp;
        for (evidence = 0; evidence < candidate->evidence_count &&
                           match.condition_count < GG_MATCH_MAX_CONDITIONS;
             evidence++) {
            uint32_t node_index = candidate->evidence[evidence];
            size_t output = match.condition_count++;
            match.condition_indexes[output] = node_index;
            match.conditions[output] = search->nodes[node_index].location;
        }
    }
    search->callback(&match, search->context);
    search->engine->totals.emitted++;
    search->emitted = 1;
    search->finished = true;
}

static void search_sequence(struct sequence_search *search, size_t step_index,
                            bool includes_inserted)
{
    size_t index, prior_step;
    if (search->finished)
        return;
    if (step_index == search->rule->step_count) {
        if (includes_inserted)
            emit_sequence(search);
        return;
    }
    size_t first = 0, end = search->engine->sequence_capacity;
    /* Only chains that include this observation can emit on this pass. */
    if (step_index == search->inserted->step_index) {
        first = (size_t)(search->inserted - search->engine->sequence);
        end = first + 1;
    }
    for (index = first; index < end; index++) {
        struct gg_sequence_candidate *candidate =
            &search->engine->sequence[index];
        if (!candidate->used || candidate->rule_index != search->rule_index ||
            candidate->step_index != step_index ||
            !candidate->operation_complete)
            continue;
        if (++search->examined > GG_SEQUENCE_SEARCH_LIMIT) {
            search->engine->totals.sequence_search_limited++;
            search->finished = true;
            return;
        }
        for (prior_step = 0; prior_step < step_index; prior_step++)
            if (same_observation(candidate, search->selected[prior_step]))
                break;
        if (prior_step != step_index)
            continue;
        if (step_index &&
            candidate->timestamp < search->selected[step_index - 1]->timestamp)
            continue;
        if (step_index &&
            !candidates_related(search->selected[step_index - 1], candidate))
            continue;
        if (step_index &&
            candidate->timestamp - search->selected[0]->timestamp >
                search->rule->window_ns)
            continue;
        search->selected[step_index] = candidate;
        if (!sequence_joins_match(search->nodes,
                search->steps[search->rule->first_step + step_index].root_node,
                candidate, search->selected))
            continue;
        search_sequence(search, step_index + 1,
                        includes_inserted || candidate == search->inserted);
        if (search->finished)
            return;
    }
}

static int observe_sequence(struct gg_engine *engine,
                            const struct gg_compiled_rule *rules,
                            const struct gg_compiled_step *steps,
                            const struct gg_compiled_expression *nodes,
                            uint32_t rule_index,
                            const struct gg_event_view *event,
                            gg_match_fn callback, void *context)
{
    const struct gg_compiled_rule *rule = &rules[rule_index];
    uint64_t observation_id = ++engine->sequence_observation_id;
    size_t step_index;
    int emitted = 0;

    if (engine->sequence_watermark > rule->window_ns &&
        event->timestamp < engine->sequence_watermark - rule->window_ns) {
        engine->totals.sequence_expired++;
        return 0;
    }
    for (step_index = 0; step_index < rule->step_count; step_index++) {
        const struct gg_compiled_step *step =
            &steps[rule->first_step + step_index];
        struct gg_rule_match local_match = {0};
        struct evaluation evaluation;
        struct gg_event_value result;
        struct gg_sequence_candidate value, *stored;
        struct sequence_search search;

        if (step->source != event->source)
            continue;
        evaluation = (struct evaluation){
            .image = engine->image, .nodes = nodes, .event = event,
            .engine = engine, .match = &local_match, .local_only = true,
        };
        result = evaluate(&evaluation, step->root_node);
        if (!result.available || !result.boolean)
            continue;
        if (engine->sequence_expiry_watermark != engine->sequence_watermark) {
            expire_sequence_candidates(engine, rules);
            engine->sequence_expiry_watermark = engine->sequence_watermark;
        }
        fill_candidate(&value, rule_index, (uint8_t)step_index,
                       observation_id, event, &local_match);
        stored = accumulate_operations(engine, &value, event,
                                       step->operation_all_mask);
        if (!stored) {
            engine->totals.evaluation_errors++;
            continue;
        }
        if (!stored->operation_complete)
            continue;
        search = (struct sequence_search){
            .engine = engine, .rule = rule, .steps = steps, .nodes = nodes,
            .rule_index = rule_index, .inserted = stored, .event = event,
            .callback = callback, .context = context,
        };
        search_sequence(&search, 0, false);
        emitted += search.emitted;
    }
    return emitted;
}

static void invalidate_previous_image(struct gg_engine *engine,
                                      const struct gg_event_view *event)
{
    const struct gg_event_value *operation =
        &event->values[GG_FIELD_EVENT_OPERATION];
    const struct gg_event_value *actor = &event->values[GG_FIELD_ACTOR];
    size_t index;

    if (event->source != GG_SOURCE_PROCESS || !operation->available ||
        !actor->available ||
        !string_equal(operation->string,
                      (struct gg_string_view){(const uint8_t *)"exec", 4}))
        return;
    for (index = 0; index < engine->sequence_capacity; index++) {
        struct gg_sequence_candidate *candidate = &engine->sequence[index];
        struct gg_object_key candidate_actor;

        if (!candidate->used || !candidate->resets_on_exec ||
            candidate->timestamp >= event->timestamp ||
            !candidate_object(candidate, GG_FIELD_ACTOR, &candidate_actor) ||
            !object_equal(candidate_actor, actor->object))
            continue;
        candidate->used = false;
        engine->totals.sequence_invalidated++;
    }
}

int gg_engine_init(struct gg_engine *engine, const struct gg_rule_image *image)
{
    if (!engine || !image || image->version != GG_RULE_IMAGE_VERSION)
        return -EINVAL;
    memset(engine, 0, sizeof(*engine));
    engine->suppression = calloc(GG_SUPPRESSION_CAPACITY,
                                 sizeof(*engine->suppression));
    engine->sequence = calloc(GG_SEQUENCE_CAPACITY, sizeof(*engine->sequence));
    if (!engine->suppression || !engine->sequence) {
        free(engine->suppression);
        free(engine->sequence);
        return -ENOMEM;
    }
    engine->image = image;
    engine->suppression_capacity = GG_SUPPRESSION_CAPACITY;
    engine->sequence_capacity = GG_SEQUENCE_CAPACITY;
    return 0;
}

int gg_engine_observe(struct gg_engine *engine,
                      const struct gg_event_view *event,
                      gg_match_fn callback, void *context)
{
    const struct gg_compiled_rule *rules;
    const struct gg_compiled_step *steps;
    const struct gg_compiled_expression *nodes;
    size_t rule_index;
    int emitted = 0;

    if (!engine || !engine->image || !event || !callback)
        return -EINVAL;
    invalidate_previous_image(engine, event);
    if (event->timestamp > engine->sequence_watermark)
        engine->sequence_watermark = event->timestamp;
    rules = image_rules(engine->image);
    steps = image_steps(engine->image);
    nodes = image_nodes(engine->image);
    for (rule_index = 0; rule_index < engine->image->rule_count; rule_index++) {
        const struct gg_compiled_rule *rule = &rules[rule_index];
        const struct gg_compiled_step *step;
        struct gg_rule_match match = {0};
        struct evaluation evaluation;
        struct gg_event_value result;

        if (rule->is_sequence) {
            emitted += observe_sequence(engine, rules, steps, nodes,
                                        (uint32_t)rule_index, event,
                                        callback, context);
            continue;
        }
        if (rule->first_step >= engine->image->step_count) {
            engine->totals.evaluation_errors++;
            continue;
        }
        step = &steps[rule->first_step];
        if (step->source != event->source)
            continue;
        match.identifier = (const uint8_t *)engine->image +
                           rule->identifier_offset;
        match.identifier_size = rule->identifier_size;
        match.metadata_id = (const uint8_t *)engine->image +
                            rule->metadata_id_offset;
        match.metadata_id_size = rule->metadata_id_size;
        match.author = (const uint8_t *)engine->image + rule->author_offset;
        match.author_size = rule->author_size;
        if (rule->mitre_size) {
            match.mitre = (const uint8_t *)engine->image + rule->mitre_offset;
            match.mitre_size = rule->mitre_size;
        }
        match.severity = (enum gg_severity)rule->severity;
        match.confidence = (enum gg_confidence)rule->confidence;
        match.actions = rule->actions;
        match.event = event;
        evaluation = (struct evaluation){
            .image = engine->image, .nodes = nodes, .event = event,
            .engine = engine, .match = &match,
        };
        result = evaluate(&evaluation, step->root_node);
        if (!result.available || !result.boolean)
            continue;
        if (step->operation_all_mask) {
            struct gg_sequence_candidate value, *stored;
            size_t evidence;
            fill_candidate(&value, (uint32_t)rule_index, 0,
                           ++engine->sequence_observation_id, event, &match);
            stored = accumulate_operations(engine, &value, event,
                                           step->operation_all_mask);
            if (!stored) {
                engine->totals.evaluation_errors++;
                continue;
            }
            if (!stored->operation_complete)
                continue;
            match.condition_count = 0;
            for (evidence = 0; evidence < stored->evidence_count &&
                               evidence < GG_MATCH_MAX_CONDITIONS; evidence++) {
                uint32_t node_index = stored->evidence[evidence];
                match.condition_indexes[evidence] = node_index;
                match.conditions[evidence] = nodes[node_index].location;
                match.condition_count++;
            }
            stored->used = false;
        }
        if (cooldown_suppresses(engine, (uint32_t)rule_index, event)) {
            engine->totals.suppressed++;
            continue;
        }
        callback(&match, context);
        engine->totals.emitted++;
        emitted++;
    }
    return emitted;
}

void gg_engine_destroy(struct gg_engine *engine)
{
    if (!engine)
        return;
    free(engine->suppression);
    free(engine->sequence);
    memset(engine, 0, sizeof(*engine));
}
