#include "rules_internal.h"

#include <arpa/inet.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct builder {
    struct gg_compiled_rule *rules;
    size_t rule_count;
    struct gg_compiled_step *steps;
    size_t step_count;
    struct gg_compiled_expression *nodes;
    size_t node_count;
    uint8_t *strings;
    size_t string_size;
    struct gg_exec_policy_rule *exec_policies;
    size_t exec_policy_count;
    uint64_t capabilities;
};

static void diagnostic(struct gg_diagnostics *diagnostics,
                       enum gg_diagnostic_level level,
                       struct gg_source_location location,
                       const char *format, ...)
{
    struct gg_diagnostic *item;
    va_list arguments;
    if (!diagnostics || diagnostics->count >= GG_MAX_DIAGNOSTICS)
        return;
    item = &diagnostics->items[diagnostics->count++];
    memset(item, 0, sizeof(*item));
    item->level = level;
    item->location = location;
    va_start(arguments, format);
    vsnprintf(item->message, sizeof(item->message), format, arguments);
    va_end(arguments);
}

bool gg_diagnostics_have_errors(const struct gg_diagnostics *diagnostics)
{
    size_t index;
    if (!diagnostics)
        return false;
    for (index = 0; index < diagnostics->count; index++)
        if (diagnostics->items[index].level == GG_DIAGNOSTIC_ERROR)
            return true;
    return false;
}

size_t gg_diagnostics_warning_count(const struct gg_diagnostics *diagnostics)
{
    size_t index, count = 0;
    if (!diagnostics)
        return 0;
    for (index = 0; index < diagnostics->count; index++)
        count += diagnostics->items[index].level == GG_DIAGNOSTIC_WARNING;
    return count;
}

static bool same_text(const struct gg_text *left, const struct gg_text *right)
{
    return left->size == right->size &&
           !memcmp(left->data, right->data, left->size);
}

static bool text_is(const struct gg_text *text, const char *value)
{
    size_t size = strlen(value);
    return text->size == size && !memcmp(text->data, value, size);
}

static bool valid_utf8(const struct gg_text *text)
{
    size_t offset = 0;
    while (offset < text->size) {
        uint8_t first = text->data[offset++];
        unsigned need, index;
        uint32_t value;
        if (first < 0x80)
            continue;
        if ((first & 0xe0) == 0xc0) { need = 1; value = first & 0x1f; }
        else if ((first & 0xf0) == 0xe0) { need = 2; value = first & 0x0f; }
        else if ((first & 0xf8) == 0xf0) { need = 3; value = first & 0x07; }
        else return false;
        if (offset + need > text->size)
            return false;
        for (index = 0; index < need; index++) {
            uint8_t next = text->data[offset++];
            if ((next & 0xc0) != 0x80)
                return false;
            value = (value << 6) | (next & 0x3f);
        }
        if ((need == 1 && value < 0x80) ||
            (need == 2 && value < 0x800) ||
            (need == 3 && value < 0x10000) ||
            value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
            return false;
    }
    return true;
}

static bool valid_rule_id(const struct gg_text *text)
{
    size_t index, last_dash = SIZE_MAX;
    if (text->size < 10 || memcmp(text->data, "GGR-", 4))
        return false;
    for (index = 4; index < text->size; index++) {
        uint8_t byte = text->data[index];
        if (byte == '-') {
            if (index == 4 || text->data[index - 1] == '-')
                return false;
            last_dash = index;
        }
        else if (!(byte >= 'A' && byte <= 'Z') &&
                 !(byte >= '0' && byte <= '9')) return false;
    }
    if (last_dash <= 4 || text->size - last_dash - 1 < 4)
        return false;
    for (index = last_dash + 1; index < text->size; index++)
        if (text->data[index] < '0' || text->data[index] > '9')
            return false;
    return true;
}

static bool valid_mitre(const struct gg_text *text)
{
    size_t index;
    if (text->size != 5 && text->size != 9)
        return false;
    if (text->data[0] != 'T')
        return false;
    for (index = 1; index < 5; index++)
        if (!((text->data[index] >= '0') && (text->data[index] <= '9')))
            return false;
    if (text->size == 9) {
        if (text->data[5] != '.')
            return false;
        for (index = 6; index < 9; index++)
            if (text->data[index] < '0' || text->data[index] > '9')
                return false;
    }
    return true;
}

static bool append_string(struct builder *builder, const struct gg_text *text,
                          uint32_t *offset, uint32_t *size)
{
    uint8_t *strings;
    if (!text->size) {
        *offset = 0;
        *size = 0;
        return true;
    }
    if (text->size > UINT32_MAX ||
        builder->string_size > UINT32_MAX - text->size)
        return false;
    strings = realloc(builder->strings, builder->string_size + text->size);
    if (!strings)
        return false;
    builder->strings = strings;
    *offset = (uint32_t)builder->string_size;
    *size = (uint32_t)text->size;
    memcpy(strings + builder->string_size, text->data, text->size);
    builder->string_size += text->size;
    return true;
}

static uint32_t append_node(struct builder *builder,
                            struct gg_source_location location)
{
    struct gg_compiled_expression *nodes;
    uint32_t index;
    if (builder->node_count >= UINT32_MAX)
        return GG_NODE_NONE;
    nodes = realloc(builder->nodes,
                    (builder->node_count + 1) * sizeof(*nodes));
    if (!nodes)
        return GG_NODE_NONE;
    builder->nodes = nodes;
    index = (uint32_t)builder->node_count++;
    memset(&nodes[index], 0, sizeof(nodes[index]));
    nodes[index].left = GG_NODE_NONE;
    nodes[index].right = GG_NODE_NONE;
    nodes[index].first_item = GG_NODE_NONE;
    nodes[index].reference_step = GG_NODE_NONE;
    nodes[index].location = location;
    return index;
}

static uint32_t field_node(struct builder *builder,
                           const struct gg_field_schema *field,
                           struct gg_source_location location)
{
    uint32_t node = append_node(builder, location);
    if (node == GG_NODE_NONE)
        return node;
    builder->nodes[node].kind = GG_EXPRESSION_FIELD;
    builder->nodes[node].type = (uint8_t)field->type;
    builder->nodes[node].field_id = field->id;
    return node;
}

static uint32_t literal_node(struct builder *builder,
                             const struct gg_field_schema *field,
                             const struct gg_syntax_value *value)
{
    uint32_t node = append_node(builder, value->location);
    struct gg_compiled_expression *compiled;
    if (node == GG_NODE_NONE)
        return node;
    compiled = &builder->nodes[node];
    compiled->kind = GG_EXPRESSION_LITERAL;
    compiled->type = (uint8_t)field->type;
    if (value->kind == GG_SYNTAX_STRING) {
        struct gg_text text = value->text;
        char uid[32];
        if (field->id == GG_FIELD_FILE_OWNER_NAME ||
            field->id == GG_FIELD_PROCESS_USER_NAME) {
            struct passwd *account = getpwnam((const char *)value->text.data);
            int written;
            if (account) {
                written = snprintf(uid, sizeof(uid), "%u",
                                   (unsigned)account->pw_uid);
                if (written <= 0 || (size_t)written >= sizeof(uid))
                    return GG_NODE_NONE;
                text = (struct gg_text){(uint8_t *)uid, (size_t)written};
            }
        }
        if (!append_string(builder, &text, &compiled->value_offset,
                           &compiled->value_size))
            return GG_NODE_NONE;
    } else if (value->kind == GG_SYNTAX_INTEGER) {
        compiled->integer = value->integer;
    } else {
        compiled->integer = value->boolean;
    }
    return node;
}

static uint32_t operator_node(struct builder *builder, enum gg_operator op,
                              uint32_t left, uint32_t right,
                              struct gg_source_location location)
{
    uint32_t node = append_node(builder, location);
    if (node == GG_NODE_NONE)
        return node;
    builder->nodes[node].kind = right == GG_NODE_NONE ?
        GG_EXPRESSION_UNARY : GG_EXPRESSION_BINARY;
    builder->nodes[node].type = GG_VALUE_BOOL;
    builder->nodes[node].operator = (uint8_t)op;
    builder->nodes[node].left = left;
    builder->nodes[node].right = right;
    return node;
}

static bool has_wildcard(const struct gg_text *text)
{
    return memchr(text->data, '*', text->size) != NULL;
}

static bool valid_pattern(const struct gg_text *text)
{
    size_t index, stars = 0;
    if (!text->size)
        return false;
    for (index = 0; index < text->size; index++) {
        if (text->data[index] != '*')
            continue;
        if (++stars > 16 || (index && text->data[index - 1] == '*'))
            return false;
    }
    return true;
}

static bool valid_username(const struct gg_text *text)
{
    size_t index;
    if (!text->size || text->size > 32 ||
        !((text->data[0] >= 'a' && text->data[0] <= 'z') ||
          text->data[0] == '_'))
        return false;
    for (index = 1; index < text->size; index++) {
        uint8_t byte = text->data[index];
        if (!((byte >= 'a' && byte <= 'z') ||
              (byte >= '0' && byte <= '9') || byte == '_' || byte == '-'))
            return false;
    }
    return true;
}

static bool valid_ip_text(const struct gg_text *text)
{
    char buffer[INET6_ADDRSTRLEN];
    uint8_t address[16];
    size_t offset = 0, components = 0;
    bool wildcard = false;
    if (!text->size || text->size >= sizeof(buffer))
        return false;
    memcpy(buffer, text->data, text->size);
    buffer[text->size] = 0;
    if (inet_pton(AF_INET, buffer, address) == 1 ||
        inet_pton(AF_INET6, buffer, address) == 1)
        return true;

    /* Wildcard IPs use four IPv4 octets. This rejects malformed globs such as
     * 999.*.*.* while keeping the author-facing syntax predictable. */
    while (offset < text->size) {
        size_t start = offset;
        unsigned value = 0;

        while (offset < text->size && text->data[offset] != '.')
            offset++;
        if (offset == start || ++components > 4)
            return false;
        if (offset - start == 1 && text->data[start] == '*') {
            wildcard = true;
        } else {
            size_t index;
            if (offset - start > 3)
                return false;
            for (index = start; index < offset; index++) {
                uint8_t byte = text->data[index];
                if (byte < '0' || byte > '9')
                    return false;
                value = value * 10 + (unsigned)(byte - '0');
            }
            if (value > 255)
                return false;
        }
        if (offset < text->size)
            offset++;
    }
    return wildcard && components == 4;
}

static const char *const file_operations[] = {
    "open", "read", "write", "create", "delete", "rename", "link",
    "symlink", "mkdir", "rmdir", "chmod", "chown", "truncate",
};
static const char *const process_operations[] = {
    "fork", "exec", "exit", "ptrace", "process_vm_write", "mmap",
    "mprotect", "pkey_mprotect", "munmap",
};
static const char *const network_operations[] = {"connect", "bind", "accept"};

static int operation_index(enum gg_source_kind source,
                           const struct gg_text *value)
{
    const char *const *names;
    size_t count, index;
    if (source == GG_SOURCE_FILE) {
        names = file_operations;
        count = sizeof(file_operations) / sizeof(file_operations[0]);
    } else if (source == GG_SOURCE_PROCESS) {
        names = process_operations;
        count = sizeof(process_operations) / sizeof(process_operations[0]);
    } else {
        names = network_operations;
        count = sizeof(network_operations) / sizeof(network_operations[0]);
    }
    for (index = 0; index < count; index++)
        if (text_is(value, names[index]))
            return (int)index;
    return -1;
}

static bool duplicate_values(const struct gg_predicate_syntax *predicate)
{
    size_t left, right;
    for (left = 0; left < predicate->value_count; left++) {
        for (right = left + 1; right < predicate->value_count; right++) {
            const struct gg_syntax_value *a = &predicate->values[left];
            const struct gg_syntax_value *b = &predicate->values[right];
            if (a->kind != b->kind)
                continue;
            if ((a->kind == GG_SYNTAX_STRING && same_text(&a->text, &b->text)) ||
                (a->kind == GG_SYNTAX_INTEGER && a->integer == b->integer) ||
                (a->kind == GG_SYNTAX_BOOLEAN && a->boolean == b->boolean))
                return true;
        }
    }
    return false;
}

static bool validate_predicate(const struct gg_predicate_syntax *predicate,
                               const struct gg_field_schema *field,
                               enum gg_source_kind source,
                               struct gg_diagnostics *diagnostics,
                               uint32_t *operation_mask)
{
    size_t index;
    enum gg_syntax_value_kind expected = field->type == GG_VALUE_INTEGER ?
        GG_SYNTAX_INTEGER : field->type == GG_VALUE_BOOL ?
        GG_SYNTAX_BOOLEAN : GG_SYNTAX_STRING;

    if (duplicate_values(predicate)) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, predicate->location,
                   "duplicate value in attribute list");
        return false;
    }
    if (predicate->require_all &&
        (field->id != GG_FIELD_EVENT_OPERATION ||
         predicate->value_count < 2)) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, predicate->location,
                   "'&&' is valid only for two or more operation values");
        return false;
    }
    for (index = 0; index < predicate->value_count; index++) {
        const struct gg_syntax_value *value = &predicate->values[index];
        if (value->kind != expected) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                       "attribute value has the wrong type");
            return false;
        }
        if (value->kind == GG_SYNTAX_STRING &&
            (!valid_utf8(&value->text) || !valid_pattern(&value->text))) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                       "invalid or excessive wildcard string");
            return false;
        }
        if (field->id == GG_FIELD_EVENT_OPERATION) {
            int bit = operation_index(source, &value->text);
            if (bit < 0) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                           "operation is invalid for this event class");
                return false;
            }
            if (predicate->require_all)
                *operation_mask |= 1u << (unsigned)bit;
        } else if (field->id == GG_FIELD_FILE_OWNER_NAME ||
                   field->id == GG_FIELD_PROCESS_USER_NAME) {
            if (!valid_username(&value->text)) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                           "invalid Linux username");
                return false;
            }
            if (!getpwnam((const char *)value->text.data))
                diagnostic(diagnostics, GG_DIAGNOSTIC_WARNING,
                           value->location,
                           "username is not present on this host");
        } else if ((field->id == GG_FIELD_NETWORK_SOURCE_IP ||
                    field->id == GG_FIELD_NETWORK_DESTINATION_IP) &&
                   !valid_ip_text(&value->text)) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                       "invalid IP address or wildcard");
            return false;
        } else if ((field->id == GG_FIELD_NETWORK_SOURCE_PORT ||
                    field->id == GG_FIELD_NETWORK_DESTINATION_PORT) &&
                   (value->integer < 1 || value->integer > 65535)) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                       "network port must be between 1 and 65535");
            return false;
        } else if (field->id == GG_FIELD_NETWORK_PROTOCOL &&
                   !text_is(&value->text, "tcp") &&
                   !text_is(&value->text, "udp")) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, value->location,
                       "network.protocol must be 'tcp' or 'udp'");
            return false;
        }
    }
    return true;
}

static uint32_t compile_predicate(struct builder *builder,
                                  const struct gg_field_schema *field,
                                  const struct gg_predicate_syntax *predicate)
{
    uint32_t root = GG_NODE_NONE;
    size_t index;
    for (index = 0; index < predicate->value_count; index++) {
        const struct gg_syntax_value *value = &predicate->values[index];
        uint32_t left = field_node(builder, field, predicate->location);
        uint32_t right = literal_node(builder, field, value);
        enum gg_operator op = value->kind == GG_SYNTAX_STRING &&
                              has_wildcard(&value->text) ?
                              GG_OPERATOR_MATCHES : GG_OPERATOR_EQUAL;
        uint32_t comparison;
        if (left == GG_NODE_NONE || right == GG_NODE_NONE)
            return GG_NODE_NONE;
        comparison = operator_node(builder, op, left, right,
                                   predicate->location);
        if (comparison == GG_NODE_NONE)
            return GG_NODE_NONE;
        root = root == GG_NODE_NONE ? comparison :
            operator_node(builder, GG_OPERATOR_OR, root, comparison,
                          predicate->location);
        if (root == GG_NODE_NONE)
            return root;
    }
    return root;
}

static uint32_t compile_block(struct builder *builder,
                              const struct gg_match_syntax *block,
                              struct gg_diagnostics *diagnostics,
                              uint32_t *operation_mask,
                              bool allow_operation_all)
{
    uint32_t root = GG_NODE_NONE;
    size_t index, prior;
    for (index = 0; index < block->predicate_count; index++) {
        const struct gg_predicate_syntax *predicate = &block->predicates[index];
        const struct gg_field_schema *field =
            gg_schema_find(predicate->field.data, predicate->field.size);
        uint32_t node;
        if (!field) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, predicate->location,
                       "unknown GGR V1 attribute '%.*s'",
                       (int)predicate->field.size, predicate->field.data);
            return GG_NODE_NONE;
        }
        if (!gg_schema_supports_source(field, block->source)) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, predicate->location,
                       "attribute is unavailable for this event class");
            return GG_NODE_NONE;
        }
        for (prior = 0; prior < index; prior++) {
            if (same_text(&predicate->field,
                          &block->predicates[prior].field)) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           predicate->location,
                           "duplicate attribute; use a value list for OR");
                return GG_NODE_NONE;
            }
        }
        if (predicate->require_all && !allow_operation_all) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, predicate->location,
                       "operation '&&' is not valid in Exclude");
            return GG_NODE_NONE;
        }
        if (!validate_predicate(predicate, field, block->source, diagnostics,
                                operation_mask))
            return GG_NODE_NONE;
        node = compile_predicate(builder, field, predicate);
        if (node == GG_NODE_NONE)
            return GG_NODE_NONE;
        root = root == GG_NODE_NONE ? node :
            operator_node(builder, GG_OPERATOR_AND, root, node,
                          predicate->location);
        if (root == GG_NODE_NONE)
            return root;
        builder->capabilities |= field->capabilities;
    }
    return root;
}

static bool append_compiled_step(struct builder *builder,
                                 const struct gg_rule_syntax *rule_syntax,
                                 const struct gg_match_syntax *syntax,
                                 struct gg_compiled_rule *rule,
                                 struct gg_diagnostics *diagnostics)
{
    struct gg_compiled_step *steps, *step;
    uint32_t root, excludes = GG_NODE_NONE, operation_mask = 0;
    size_t index;
    steps = realloc(builder->steps,
                    (builder->step_count + 1) * sizeof(*steps));
    if (!steps)
        return false;
    builder->steps = steps;
    step = &steps[builder->step_count++];
    memset(step, 0, sizeof(*step));
    step->source = (uint8_t)syntax->source;
    root = compile_block(builder, syntax, diagnostics, &operation_mask, true);
    if (root == GG_NODE_NONE)
        return false;
    for (index = 0; index < rule_syntax->exclude_count; index++) {
        const struct gg_match_syntax *exclude = &rule_syntax->excludes[index];
        uint32_t unused = 0, node;
        if (exclude->source != syntax->source)
            continue;
        node = compile_block(builder, exclude, diagnostics, &unused, false);
        if (node == GG_NODE_NONE)
            return false;
        excludes = excludes == GG_NODE_NONE ? node :
            operator_node(builder, GG_OPERATOR_OR, excludes, node,
                          exclude->location);
        if (excludes == GG_NODE_NONE)
            return false;
    }
    if (excludes != GG_NODE_NONE) {
        uint32_t negated = operator_node(builder, GG_OPERATOR_EXCLUDE_NOT,
                                         excludes,
                                         GG_NODE_NONE, syntax->location);
        root = operator_node(builder, GG_OPERATOR_AND, root, negated,
                             syntax->location);
        if (root == GG_NODE_NONE)
            return false;
    }
    step->root_node = root;
    step->operation_all_mask = operation_mask;
    rule->capabilities |= syntax->source == GG_SOURCE_FILE ? GG_CAP_FILE :
                          syntax->source == GG_SOURCE_PROCESS ? GG_CAP_PROCESS :
                          GG_CAP_NETWORK;
    return true;
}

static bool kernel_block_pattern_supported(const struct gg_text *text)
{
    size_t index;
    bool wildcard = false;
    for (index = 0; index < text->size; index++) {
        if (text->data[index] == '\\')
            return false;
        if (text->data[index] == '*') {
            if (wildcard || index + 1 != text->size)
                return false;
            wildcard = true;
        }
    }
    return true;
}

static bool validate_block_profile(const struct gg_rule_syntax *syntax,
                                   struct gg_diagnostics *diagnostics)
{
    const struct gg_match_syntax *match = &syntax->match;
    bool has_exec = false;
    size_t predicate, value;

    if (syntax->next_count || syntax->exclude_count ||
        match->source != GG_SOURCE_PROCESS) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, match->location,
                   "block currently supports standalone process exec rules without exclusions");
        return false;
    }
    for (predicate = 0; predicate < match->predicate_count; predicate++) {
        const struct gg_predicate_syntax *item = &match->predicates[predicate];
        bool operation = text_is(&item->field, "operation");
        if (operation) {
            has_exec = item->value_count == 1 && !item->require_all &&
                item->values[0].kind == GG_SYNTAX_STRING &&
                text_is(&item->values[0].text, "exec");
            if (!has_exec) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, item->location,
                           "block process operation must be exactly exec");
                return false;
            }
            continue;
        }
        if (!text_is(&item->field, "process.name") &&
            !text_is(&item->field, "process.path") &&
            !text_is(&item->field, "process.user")) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, item->location,
                       "attribute is unavailable to the process exec block hook");
            return false;
        }
        if (item->value_count > GG_EXEC_POLICY_MAX_VALUES) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, item->location,
                       "block attribute exceeds the kernel value limit");
            return false;
        }
        for (value = 0; value < item->value_count; value++) {
            if (item->values[value].kind != GG_SYNTAX_STRING ||
                !kernel_block_pattern_supported(&item->values[value].text) ||
                item->values[value].text.size > GG_EXEC_POLICY_PATTERN_SIZE) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           item->values[value].location,
                           "block strings support exact values or one trailing wildcard");
                return false;
            }
            if (text_is(&item->field, "process.user") &&
                !getpwnam((const char *)item->values[value].text.data)) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           item->values[value].location,
                           "block user must exist on this host");
                return false;
            }
        }
    }
    if (!has_exec) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, match->location,
                   "block process rule requires operation = \"exec\"");
        return false;
    }
    return true;
}

static void copy_policy_pattern(struct gg_exec_policy_pattern *destination,
                                const struct gg_text *source)
{
    size_t size = source->size;
    if (size && source->data[size - 1] == '*') {
        destination->prefix = 1;
        size--;
    }
    destination->size = (unsigned short)size;
    memcpy(destination->value, source->data, size);
}

static bool append_exec_policy(struct builder *builder,
                               const struct gg_rule_syntax *syntax,
                               struct gg_diagnostics *diagnostics)
{
    struct gg_exec_policy_rule *policies, *policy;
    size_t predicate, value;
    if (!(syntax->actions & GG_ACTION_BLOCK))
        return true;
    if (builder->exec_policy_count >= GG_EXEC_POLICY_MAX_RULES) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, syntax->location,
                   "rule pack exceeds the kernel block rule limit");
        return false;
    }
    policies = realloc(builder->exec_policies,
        (builder->exec_policy_count + 1) * sizeof(*policies));
    if (!policies)
        return false;
    builder->exec_policies = policies;
    policy = &policies[builder->exec_policy_count++];
    memset(policy, 0, sizeof(*policy));
    for (predicate = 0; predicate < syntax->match.predicate_count; predicate++) {
        const struct gg_predicate_syntax *item =
            &syntax->match.predicates[predicate];
        if (text_is(&item->field, "process.name")) {
            policy->name_count = (unsigned char)item->value_count;
            for (value = 0; value < item->value_count; value++)
                copy_policy_pattern(&policy->names[value],
                                    &item->values[value].text);
        } else if (text_is(&item->field, "process.path")) {
            policy->path_count = (unsigned char)item->value_count;
            for (value = 0; value < item->value_count; value++)
                copy_policy_pattern(&policy->paths[value],
                                    &item->values[value].text);
        } else if (text_is(&item->field, "process.user")) {
            policy->user_count = (unsigned char)item->value_count;
            for (value = 0; value < item->value_count; value++)
                policy->users[value] = (unsigned int)getpwnam(
                    (const char *)item->values[value].text.data)->pw_uid;
        }
    }
    return true;
}

static bool compile_rule(struct builder *builder,
                         const struct gg_rule_syntax *syntax,
                         struct gg_diagnostics *diagnostics)
{
    struct gg_compiled_rule *rules, *rule;
    size_t index;
    if (!syntax->author.size || !valid_utf8(&syntax->author) ||
        !valid_rule_id(&syntax->metadata_id)) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, syntax->location,
                   "invalid rule id or author");
        return false;
    }
    for (index = 0; index < syntax->mitre_count; index++) {
        if (!valid_mitre(&syntax->mitre[index])) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, syntax->location,
                       "invalid MITRE ATT&CK technique id");
            return false;
        }
    }
    if ((syntax->actions & GG_ACTION_BLOCK) &&
        !validate_block_profile(syntax, diagnostics))
        return false;
    if (!append_exec_policy(builder, syntax, diagnostics))
        return false;
    for (index = 0; index < syntax->exclude_count; index++) {
        size_t stage;
        bool used = syntax->excludes[index].source == syntax->match.source;
        for (stage = 0; stage < syntax->next_count; stage++)
            used |= syntax->excludes[index].source == syntax->next[stage].source;
        if (!used) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->excludes[index].location,
                       "Exclude event class is not used by Match or Next");
            return false;
        }
    }
    rules = realloc(builder->rules,
                    (builder->rule_count + 1) * sizeof(*rules));
    if (!rules)
        return false;
    builder->rules = rules;
    rule = &rules[builder->rule_count++];
    memset(rule, 0, sizeof(*rule));
    rule->severity = (uint8_t)syntax->severity;
    rule->confidence = (uint8_t)syntax->confidence;
    rule->actions = syntax->actions;
    rule->is_sequence = syntax->next_count != 0;
    rule->window_ns = GG_INTERNAL_CORRELATION_WINDOW_NS;
    rule->first_step = (uint32_t)builder->step_count;
    rule->step_count = (uint32_t)(syntax->next_count + 1);
    if (!append_string(builder, &syntax->identifier,
                       &rule->identifier_offset, &rule->identifier_size) ||
        !append_string(builder, &syntax->metadata_id,
                       &rule->metadata_id_offset, &rule->metadata_id_size) ||
        !append_string(builder, &syntax->author,
                       &rule->author_offset, &rule->author_size) ||
        !append_compiled_step(builder, syntax, &syntax->match, rule,
                              diagnostics))
        return false;
    for (index = 0; index < syntax->mitre_count; index++) {
        struct gg_text comma = {.data = (uint8_t *)",", .size = 1};
        uint32_t offset, size;
        if ((index && !append_string(builder, &comma, &offset, &size)) ||
            !append_string(builder, &syntax->mitre[index], &offset, &size))
            return false;
        if (!index)
            rule->mitre_offset = offset;
        rule->mitre_size += size + (index != 0);
    }
    for (index = 0; index < syntax->next_count; index++)
        if (!append_compiled_step(builder, syntax, &syntax->next[index], rule,
                                  diagnostics))
            return false;
    builder->capabilities |= rule->capabilities;
    return true;
}

static void free_builder(struct builder *builder)
{
    free(builder->rules);
    free(builder->steps);
    free(builder->nodes);
    free(builder->strings);
    free(builder->exec_policies);
}

static size_t align_size(size_t value, size_t alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

static struct gg_rule_image *finish_image(struct builder *builder,
                                          size_t warning_count)
{
    size_t rules_offset = align_size(sizeof(struct gg_rule_image), 8);
    size_t steps_offset = align_size(rules_offset +
        builder->rule_count * sizeof(*builder->rules), 8);
    size_t nodes_offset = align_size(steps_offset +
        builder->step_count * sizeof(*builder->steps), 8);
    size_t policies_offset = align_size(nodes_offset +
        builder->node_count * sizeof(*builder->nodes), 8);
    size_t strings_offset = align_size(policies_offset +
        builder->exec_policy_count * sizeof(*builder->exec_policies), 8);
    size_t total = strings_offset + builder->string_size;
    struct gg_rule_image *image;
    size_t index;
    if (total > UINT32_MAX)
        return NULL;
    image = calloc(1, total);
    if (!image)
        return NULL;
    image->magic = GG_RULE_IMAGE_MAGIC;
    image->version = GG_RULE_IMAGE_VERSION;
    image->total_size = (uint32_t)total;
    image->rule_count = (uint32_t)builder->rule_count;
    image->step_count = (uint32_t)builder->step_count;
    image->node_count = (uint32_t)builder->node_count;
    image->rules_offset = (uint32_t)rules_offset;
    image->steps_offset = (uint32_t)steps_offset;
    image->nodes_offset = (uint32_t)nodes_offset;
    image->strings_offset = (uint32_t)strings_offset;
    image->strings_size = (uint32_t)builder->string_size;
    image->warning_count = (uint32_t)warning_count;
    image->exec_policy_offset = (uint32_t)policies_offset;
    image->exec_policy_count = (uint32_t)builder->exec_policy_count;
    image->capabilities = builder->capabilities;
    for (index = 0; index < builder->rule_count; index++) {
        struct gg_compiled_rule *rule = &builder->rules[index];
        rule->identifier_offset += image->strings_offset;
        rule->metadata_id_offset += image->strings_offset;
        rule->author_offset += image->strings_offset;
        if (rule->mitre_size)
            rule->mitre_offset += image->strings_offset;
    }
    for (index = 0; index < builder->node_count; index++)
        if (builder->nodes[index].value_size)
            builder->nodes[index].value_offset += image->strings_offset;
    memcpy((uint8_t *)image + rules_offset, builder->rules,
           builder->rule_count * sizeof(*builder->rules));
    memcpy((uint8_t *)image + steps_offset, builder->steps,
           builder->step_count * sizeof(*builder->steps));
    memcpy((uint8_t *)image + nodes_offset, builder->nodes,
           builder->node_count * sizeof(*builder->nodes));
    memcpy((uint8_t *)image + policies_offset, builder->exec_policies,
           builder->exec_policy_count * sizeof(*builder->exec_policies));
    memcpy((uint8_t *)image + strings_offset, builder->strings,
           builder->string_size);
    return image;
}

int gg_rules_compile(const struct gg_syntax_pack *syntax,
                     struct gg_rule_image **out,
                     struct gg_diagnostics *diagnostics)
{
    struct builder builder = {0};
    size_t rule, prior;
    if (!syntax || !out || !diagnostics)
        return -1;
    *out = NULL;
    diagnostics->count = 0;
    if (syntax->version != 1 || !syntax->rule_count) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                   (struct gg_source_location){0, 1, 1},
                   "unsupported or empty syntax pack");
        return -1;
    }
    for (rule = 0; rule < syntax->rule_count; rule++) {
        for (prior = 0; prior < rule; prior++) {
            if (same_text(&syntax->rules[rule].identifier,
                          &syntax->rules[prior].identifier) ||
                same_text(&syntax->rules[rule].metadata_id,
                          &syntax->rules[prior].metadata_id)) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           syntax->rules[rule].location,
                           "duplicate rule name or metadata id");
                free_builder(&builder);
                return -1;
            }
        }
        if (!compile_rule(&builder, &syntax->rules[rule], diagnostics)) {
            if (!gg_diagnostics_have_errors(diagnostics))
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           syntax->rules[rule].location,
                           "could not compile rule");
            free_builder(&builder);
            return -1;
        }
    }
    *out = finish_image(&builder, gg_diagnostics_warning_count(diagnostics));
    free_builder(&builder);
    if (!*out) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                   (struct gg_source_location){0, 1, 1},
                   "could not allocate compiled rule image");
        return -1;
    }
    return 0;
}

void gg_rule_image_free(struct gg_rule_image *image)
{
    free(image);
}

size_t gg_rule_image_rule_count(const struct gg_rule_image *image)
{
    return image ? image->rule_count : 0;
}

uint64_t gg_rule_image_capabilities(const struct gg_rule_image *image)
{
    return image ? image->capabilities : 0;
}

bool gg_rule_image_has_block_actions(const struct gg_rule_image *image)
{
    const struct gg_compiled_rule *rules;
    size_t index;

    if (!image || image->magic != GG_RULE_IMAGE_MAGIC)
        return false;
    rules = (const void *)((const uint8_t *)image + image->rules_offset);
    for (index = 0; index < image->rule_count; index++)
        if (rules[index].actions & GG_ACTION_BLOCK)
            return true;
    return false;
}

size_t gg_rule_image_exec_policies(const struct gg_rule_image *image,
                                   const struct gg_exec_policy_rule **policies)
{
    if (policies)
        *policies = NULL;
    if (!image || image->magic != GG_RULE_IMAGE_MAGIC || !policies)
        return 0;
    *policies = (const void *)((const uint8_t *)image +
                              image->exec_policy_offset);
    return image->exec_policy_count;
}
