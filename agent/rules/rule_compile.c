#include "rules_internal.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GG_RULE_IMAGE_MAGIC 0x47524731u
#define GG_MAX_PATTERN_BYTES 256u
#define GG_MAX_WILDCARDS 16u
#define GG_MAX_SEQUENCE_WINDOW_NS (600ULL * 1000000000ULL)

struct builder {
    struct gg_compiled_rule *rules;
    size_t rule_count;
    struct gg_compiled_step *steps;
    size_t step_count;
    struct gg_compiled_expression *nodes;
    size_t node_count;
    uint8_t *strings;
    size_t string_size;
    uint64_t capabilities;
};

struct compile_context {
    struct builder *builder;
    struct gg_diagnostics *diagnostics;
    const struct gg_sequence_syntax *sequence;
    enum gg_source_kind source;
    size_t current_step;
    uint64_t capabilities;
    bool positive_join;
    bool has_outcome;
    bool has_connect;
    bool has_network_selector;
    bool has_process_name;
    bool has_other_selector;
    bool has_command_line;
    bool has_truncation_guard;
    bool has_file_directory;
    bool has_file_name;
};

struct compiled_value {
    enum gg_value_type type;
    enum gg_value_type element_type;
    uint32_t node;
    bool reference;
    bool local_field;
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
        return true;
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
        if (diagnostics->items[index].level == GG_DIAGNOSTIC_WARNING)
            count++;
    return count;
}

static bool same_text(const struct gg_text *left, const struct gg_text *right)
{
    return left->size == right->size &&
           memcmp(left->data, right->data, left->size) == 0;
}

/* Metadata is displayed in logs and UIs, so it must be well-formed UTF-8.
 * Match literals intentionally remain arbitrary byte strings for Linux paths. */
static bool valid_utf8(const struct gg_text *text)
{
    size_t index = 0;
    while (index < text->size) {
        uint8_t first = text->data[index++];
        size_t remaining;
        uint8_t second;

        if (first <= 0x7f)
            continue;
        if (first >= 0xc2 && first <= 0xdf)
            remaining = 1;
        else if (first >= 0xe0 && first <= 0xef)
            remaining = 2;
        else if (first >= 0xf0 && first <= 0xf4)
            remaining = 3;
        else
            return false;
        if (text->size - index < remaining)
            return false;
        second = text->data[index];
        if ((first == 0xe0 && second < 0xa0) ||
            (first == 0xed && second > 0x9f) ||
            (first == 0xf0 && second < 0x90) ||
            (first == 0xf4 && second > 0x8f))
            return false;
        while (remaining--) {
            if ((text->data[index++] & 0xc0) != 0x80)
                return false;
        }
    }
    return true;
}

static bool valid_date(const struct gg_text *text, int *value)
{
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int year, month, day, maximum;
    char tail;

    if (text->size != 10 ||
        sscanf((const char *)text->data, "%4d-%2d-%2d%c",
               &year, &month, &day, &tail) != 3 ||
        year < 1 || month < 1 || month > 12)
        return false;
    maximum = days[month - 1];
    if (month == 2 && (year % 400 == 0 || (year % 4 == 0 && year % 100 != 0)))
        maximum++;
    if (day < 1 || day > maximum)
        return false;
    *value = year * 10000 + month * 100 + day;
    return true;
}

static bool append_string(struct builder *builder, const struct gg_text *text,
                          uint32_t *offset, uint32_t *size)
{
    uint8_t *strings;
    if (!text->data || !text->size) {
        *offset = 0;
        *size = 0;
        return true;
    }
    if (builder->string_size > UINT32_MAX - text->size)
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

static uint32_t append_node(struct compile_context *context,
                            const struct gg_expression *syntax)
{
    struct gg_compiled_expression *nodes;
    uint32_t index;
    if (context->builder->node_count >= UINT32_MAX)
        return GG_NODE_NONE;
    nodes = realloc(context->builder->nodes,
                    (context->builder->node_count + 1) * sizeof(*nodes));
    if (!nodes)
        return GG_NODE_NONE;
    context->builder->nodes = nodes;
    index = (uint32_t)context->builder->node_count++;
    memset(&nodes[index], 0, sizeof(nodes[index]));
    nodes[index].left = GG_NODE_NONE;
    nodes[index].right = GG_NODE_NONE;
    nodes[index].first_item = GG_NODE_NONE;
    nodes[index].reference_step = GG_NODE_NONE;
    nodes[index].location = syntax->location;
    return index;
}

static bool types_equal(enum gg_value_type left, enum gg_value_type right)
{
    if (left == right)
        return true;
    return (left == GG_VALUE_PATH && right == GG_VALUE_STRING) ||
           (left == GG_VALUE_STRING && right == GG_VALUE_PATH);
}

static bool object_type(enum gg_value_type type)
{
    return type == GG_VALUE_PROCESS_OBJECT || type == GG_VALUE_FILE_OBJECT;
}

static bool parse_ip(const struct gg_text *text, bool cidr,
                     uint8_t address[16], uint8_t *family_value,
                     uint8_t *prefix_value)
{
    char buffer[INET6_ADDRSTRLEN + 8];
    char *slash = NULL, *end;
    unsigned long prefix;
    int family, maximum;

    if (!text->size || text->size >= sizeof(buffer))
        return false;
    memcpy(buffer, text->data, text->size);
    buffer[text->size] = 0;
    if (cidr) {
        slash = strrchr(buffer, '/');
        if (!slash || slash == buffer || !slash[1])
            return false;
        *slash++ = 0;
    }
    family = strchr(buffer, ':') ? AF_INET6 : AF_INET;
    maximum = family == AF_INET6 ? 128 : 32;
    if (inet_pton(family, buffer, address) != 1)
        return false;
    *family_value = family == AF_INET ? 4 : 6;
    *prefix_value = (uint8_t)maximum;
    if (!cidr)
        return true;
    prefix = strtoul(slash, &end, 10);
    if (*end != 0 || prefix > (unsigned long)maximum)
        return false;
    *prefix_value = (uint8_t)prefix;
    return true;
}

static bool validate_pattern(struct compile_context *context,
                             const struct gg_expression *pattern,
                             enum gg_value_type subject_type)
{
    size_t index, wildcards = 0;
    bool broad = true;
    if (pattern->kind != GG_EXPRESSION_LITERAL ||
        pattern->literal_kind != GG_LITERAL_STRING) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   pattern->location, "wildcard pattern must be a string literal");
        return false;
    }
    if (pattern->text.size > GG_MAX_PATTERN_BYTES) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   pattern->location, "wildcard pattern exceeds %u bytes",
                   GG_MAX_PATTERN_BYTES);
        return false;
    }
    for (index = 0; index < pattern->text.size; index++) {
        uint8_t byte = pattern->text.data[index];
        if (byte == '\\' && index + 1 < pattern->text.size) {
            index++;
            broad = false;
            continue;
        }
        if (byte == '*' || byte == '?') {
            wildcards++;
            if (byte == '*' && index + 1 < pattern->text.size &&
                pattern->text.data[index + 1] == '*') {
                wildcards++;
                if (subject_type != GG_VALUE_PATH) {
                    diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                               pattern->location,
                               "'**' is valid only for path fields");
                    return false;
                }
                index++;
            }
        } else {
            broad = false;
        }
    }
    if (wildcards > GG_MAX_WILDCARDS) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   pattern->location, "wildcard pattern exceeds %u tokens",
                   GG_MAX_WILDCARDS);
        return false;
    }
    if (broad)
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_WARNING,
                   pattern->location, "wildcard pattern matches every value");
    return true;
}

static const struct gg_sequence_step_syntax *find_prior_step(
    const struct compile_context *context, const uint8_t *name, size_t size,
    uint32_t *step_index)
{
    size_t index;
    if (!context->sequence)
        return NULL;
    for (index = 0; index < context->current_step; index++) {
        const struct gg_sequence_step_syntax *step = &context->sequence->steps[index];
        if (step->name.size == size && !memcmp(step->name.data, name, size)) {
            *step_index = (uint32_t)index;
            return step;
        }
    }
    return NULL;
}

static struct compiled_value compile_expression(struct compile_context *context,
                                                const struct gg_expression *syntax,
                                                bool positive);

static struct compiled_value invalid_value(void)
{
    return (struct compiled_value){.type = GG_VALUE_INVALID,
                                   .node = GG_NODE_NONE};
}

static void track_field(struct compile_context *context, enum gg_field_id id)
{
    if (id == GG_FIELD_EVENT_OUTCOME)
        context->has_outcome = true;
    else if (id == GG_FIELD_NETWORK_ADDRESS || id == GG_FIELD_NETWORK_PORT)
        context->has_network_selector = true;
    else if (id == GG_FIELD_PROCESS_NAME)
        context->has_process_name = true;
    else if (id == GG_FIELD_PROCESS_COMMAND_LINE || id == GG_FIELD_PROCESS_ARGUMENTS)
        context->has_command_line = true;
    else if (id == GG_FIELD_PROCESS_ARGUMENTS_TRUNCATED)
        context->has_truncation_guard = true;
    else if (id == GG_FIELD_FILE_DIRECTORY || id == GG_FIELD_FILE_FULL_PATH)
        context->has_file_directory = true;
    else if (id == GG_FIELD_FILE_NAME)
        context->has_file_name = true;

    if (id != GG_FIELD_EVENT_OPERATION && id != GG_FIELD_EVENT_OUTCOME &&
        id != GG_FIELD_PROCESS_NAME)
        context->has_other_selector = true;
}

static struct compiled_value compile_field(struct compile_context *context,
                                           const struct gg_expression *syntax,
                                           bool reference)
{
    const struct gg_field_schema *field;
    const struct gg_sequence_step_syntax *step = NULL;
    const uint8_t *field_name = syntax->text.data;
    size_t field_size = syntax->text.size;
    uint32_t reference_step = GG_NODE_NONE;
    uint32_t node = append_node(context, syntax);

    if (node == GG_NODE_NONE)
        return invalid_value();
    if (reference) {
        const uint8_t *dot = memchr(field_name, '.', field_size);
        size_t step_name_size;
        if (!dot || dot == field_name || dot + 1 == field_name + field_size) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->location, "step reference requires '$step.field'");
            return invalid_value();
        }
        step_name_size = (size_t)(dot - field_name);
        step = find_prior_step(context, field_name, step_name_size, &reference_step);
        if (!step) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->location, "reference must name an earlier step");
            return invalid_value();
        }
        field_name = dot + 1;
        field_size -= step_name_size + 1;
    }
    field = gg_schema_find(field_name, field_size);
    if (!field) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   syntax->location, "unknown or unstable field '%.*s'",
                   (int)field_size, field_name);
        return invalid_value();
    }
    if (!gg_schema_supports_source(field, reference ? step->match.source : context->source)) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   syntax->location, "field '%s' is unavailable for this source",
                   field->name);
        return invalid_value();
    }
    if (reference && !object_type(field->type)) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   syntax->location,
                   "sequence references are limited to semantic objects");
        return invalid_value();
    }
    context->capabilities |= field->capabilities;
    if (!reference)
        track_field(context, field->id);
    context->builder->nodes[node].kind = reference ? GG_EXPRESSION_REFERENCE : GG_EXPRESSION_FIELD;
    context->builder->nodes[node].type = field->type;
    context->builder->nodes[node].element_type = field->element_type;
    context->builder->nodes[node].field_id = field->id;
    context->builder->nodes[node].reference_step = reference_step;
    return (struct compiled_value){field->type, field->element_type, node,
                                   reference, !reference};
}

static struct compiled_value compile_literal(struct compile_context *context,
                                             const struct gg_expression *syntax)
{
    struct gg_compiled_expression *node;
    enum gg_value_type type;
    uint32_t index = append_node(context, syntax);
    if (index == GG_NODE_NONE)
        return invalid_value();
    switch (syntax->literal_kind) {
    case GG_LITERAL_STRING: type = GG_VALUE_STRING; break;
    case GG_LITERAL_INTEGER: type = GG_VALUE_INTEGER; break;
    case GG_LITERAL_BOOLEAN: type = GG_VALUE_BOOL; break;
    case GG_LITERAL_IP: type = GG_VALUE_IP; break;
    case GG_LITERAL_CIDR: type = GG_VALUE_CIDR; break;
    case GG_LITERAL_DURATION: type = GG_VALUE_INTEGER; break;
    default: return invalid_value();
    }
    node = &context->builder->nodes[index];
    if ((type == GG_VALUE_IP || type == GG_VALUE_CIDR) &&
        !parse_ip(&syntax->text, type == GG_VALUE_CIDR, node->ip,
                  &node->ip_family, &node->ip_prefix)) {
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   syntax->location, "invalid IP or CIDR literal");
        return invalid_value();
    }
    node->kind = GG_EXPRESSION_LITERAL;
    node->type = type;
    node->integer = syntax->literal_kind == GG_LITERAL_BOOLEAN ?
                    syntax->boolean : syntax->integer;
    node->duration_ns = syntax->duration_ns;
    if (syntax->text.size && !append_string(context->builder, &syntax->text,
                                            &node->value_offset,
                                            &node->value_size))
        return invalid_value();
    return (struct compiled_value){type, GG_VALUE_INVALID, index, false, false};
}

static struct compiled_value compile_list(struct compile_context *context,
                                          const struct gg_expression *syntax)
{
    uint32_t index = append_node(context, syntax);
    enum gg_value_type element = GG_VALUE_INVALID;
    size_t item;
    if (index == GG_NODE_NONE)
        return invalid_value();
    context->builder->nodes[index].kind = GG_EXPRESSION_LIST;
    context->builder->nodes[index].type = GG_VALUE_LIST;
    context->builder->nodes[index].first_item = (uint32_t)context->builder->node_count;
    for (item = 0; item < syntax->item_count; item++) {
        struct compiled_value value;
        if (syntax->items[item]->kind != GG_EXPRESSION_LITERAL) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->items[item]->location,
                       "list items must be literals");
            return invalid_value();
        }
        value = compile_literal(context, syntax->items[item]);
        if (value.type == GG_VALUE_INVALID)
            return value;
        if (element == GG_VALUE_INVALID)
            element = value.type;
        else if (!types_equal(element, value.type)) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->items[item]->location,
                       "list items must have one type");
            return invalid_value();
        }
    }
    context->builder->nodes[index].element_type = element;
    context->builder->nodes[index].item_count = (uint32_t)syntax->item_count;
    return (struct compiled_value){GG_VALUE_LIST, element, index, false, false};
}

static bool binary_types(struct compile_context *context,
                         const struct gg_expression *syntax,
                         struct compiled_value left,
                         struct compiled_value right)
{
    bool valid = false;
    switch (syntax->operator) {
    case GG_OPERATOR_EQUAL:
    case GG_OPERATOR_NOT_EQUAL:
        valid = types_equal(left.type, right.type) &&
                left.type != GG_VALUE_LIST &&
                left.type != GG_VALUE_MEMORY_RANGE &&
                left.type != GG_VALUE_CIDR;
        break;
    case GG_OPERATOR_LESS:
    case GG_OPERATOR_LESS_EQUAL:
    case GG_OPERATOR_GREATER:
    case GG_OPERATOR_GREATER_EQUAL:
        valid = left.type == GG_VALUE_INTEGER && right.type == GG_VALUE_INTEGER;
        break;
    case GG_OPERATOR_IN:
        valid = (right.type == GG_VALUE_LIST &&
                 (types_equal(left.type, right.element_type) ||
                  (left.type == GG_VALUE_IP &&
                   right.element_type == GG_VALUE_CIDR))) ||
                (left.type == GG_VALUE_IP && right.type == GG_VALUE_CIDR);
        break;
    case GG_OPERATOR_CONTAINS:
        valid = (left.type == GG_VALUE_STRING ||
                 (left.type == GG_VALUE_LIST && left.element_type == GG_VALUE_STRING)) &&
                right.type == GG_VALUE_STRING;
        break;
    case GG_OPERATOR_STARTS_WITH:
    case GG_OPERATOR_ENDS_WITH:
        valid = left.type == GG_VALUE_STRING && right.type == GG_VALUE_STRING;
        break;
    case GG_OPERATOR_MATCHES:
        valid = (left.type == GG_VALUE_STRING || left.type == GG_VALUE_PATH) &&
                right.type == GG_VALUE_STRING &&
                validate_pattern(context, syntax->right, left.type);
        break;
    case GG_OPERATOR_UNDER:
        valid = left.type == GG_VALUE_PATH &&
                (right.type == GG_VALUE_PATH || right.type == GG_VALUE_STRING);
        break;
    case GG_OPERATOR_OVERLAPS:
        valid = left.type == GG_VALUE_MEMORY_RANGE &&
                right.type == GG_VALUE_MEMORY_RANGE;
        break;
    default:
        break;
    }
    if (!valid && !gg_diagnostics_have_errors(context->diagnostics))
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                   syntax->location, "operator cannot be applied to these types");
    return valid;
}

static struct compiled_value compile_expression(struct compile_context *context,
                                                const struct gg_expression *syntax,
                                                bool positive)
{
    struct compiled_value left, right;
    struct gg_compiled_expression *node;
    uint32_t index;

    switch (syntax->kind) {
    case GG_EXPRESSION_LITERAL:
        return compile_literal(context, syntax);
    case GG_EXPRESSION_FIELD:
        return compile_field(context, syntax, false);
    case GG_EXPRESSION_REFERENCE:
        return compile_field(context, syntax, true);
    case GG_EXPRESSION_LIST:
        return compile_list(context, syntax);
    case GG_EXPRESSION_EXISTS:
        index = append_node(context, syntax);
        left = compile_expression(context, syntax->left, false);
        if (index == GG_NODE_NONE || left.type == GG_VALUE_INVALID)
            return invalid_value();
        if (!left.local_field && !left.reference) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->location, "exists() requires a field");
            return invalid_value();
        }
        node = &context->builder->nodes[index];
        node->kind = GG_EXPRESSION_EXISTS;
        node->type = GG_VALUE_BOOL;
        node->left = left.node;
        return (struct compiled_value){GG_VALUE_BOOL, GG_VALUE_INVALID,
                                       index, false, false};
    case GG_EXPRESSION_UNARY:
        index = append_node(context, syntax);
        left = compile_expression(context, syntax->left, false);
        if (index == GG_NODE_NONE || left.type == GG_VALUE_INVALID)
            return invalid_value();
        if (syntax->operator != GG_OPERATOR_NOT || left.type != GG_VALUE_BOOL) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->location, "not requires a boolean expression");
            return invalid_value();
        }
        node = &context->builder->nodes[index];
        node->kind = GG_EXPRESSION_UNARY;
        node->type = GG_VALUE_BOOL;
        node->operator = syntax->operator;
        node->left = left.node;
        return (struct compiled_value){GG_VALUE_BOOL, GG_VALUE_INVALID,
                                       index, false, false};
    case GG_EXPRESSION_BINARY:
        index = append_node(context, syntax);
        left = compile_expression(context, syntax->left,
                                  positive && syntax->operator == GG_OPERATOR_AND);
        right = compile_expression(context, syntax->right,
                                   positive && syntax->operator == GG_OPERATOR_AND);
        if (index == GG_NODE_NONE || left.type == GG_VALUE_INVALID ||
            right.type == GG_VALUE_INVALID)
            return invalid_value();
        if (syntax->operator == GG_OPERATOR_AND || syntax->operator == GG_OPERATOR_OR) {
            if (left.type != GG_VALUE_BOOL || right.type != GG_VALUE_BOOL) {
                diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                           syntax->location, "and/or requires boolean expressions");
                return invalid_value();
            }
        } else if (!binary_types(context, syntax, left, right)) {
            return invalid_value();
        }
        if ((left.reference || right.reference) &&
            (!positive || syntax->operator != GG_OPERATOR_EQUAL ||
             !object_type(left.type) || left.type != right.type ||
             !((left.reference && right.local_field) ||
               (right.reference && left.local_field)))) {
            diagnostic(context->diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax->location,
                       "sequence references require a positive object equality");
            return invalid_value();
        }
        if (positive && syntax->operator == GG_OPERATOR_EQUAL &&
            object_type(left.type) && left.type == right.type &&
            ((left.reference && right.local_field) ||
             (right.reference && left.local_field)))
            context->positive_join = true;
        if (syntax->operator == GG_OPERATOR_EQUAL &&
            ((left.local_field && context->builder->nodes[left.node].field_id == GG_FIELD_EVENT_OPERATION &&
              syntax->right->kind == GG_EXPRESSION_LITERAL && syntax->right->text.size == 7 &&
              !memcmp(syntax->right->text.data, "connect", 7)) ||
             (right.local_field && context->builder->nodes[right.node].field_id == GG_FIELD_EVENT_OPERATION &&
              syntax->left->kind == GG_EXPRESSION_LITERAL && syntax->left->text.size == 7 &&
              !memcmp(syntax->left->text.data, "connect", 7))))
            context->has_connect = true;
        node = &context->builder->nodes[index];
        node->kind = GG_EXPRESSION_BINARY;
        node->type = GG_VALUE_BOOL;
        node->operator = syntax->operator;
        node->left = left.node;
        node->right = right.node;
        return (struct compiled_value){GG_VALUE_BOOL, GG_VALUE_INVALID,
                                       index, false, false};
    }
    return invalid_value();
}

static bool append_step(struct builder *builder, struct gg_compiled_step **step)
{
    struct gg_compiled_step *steps = realloc(
        builder->steps, (builder->step_count + 1) * sizeof(*steps));
    if (!steps)
        return false;
    builder->steps = steps;
    *step = &steps[builder->step_count++];
    memset(*step, 0, sizeof(**step));
    return true;
}

static void lint_step(struct compile_context *context,
                      struct gg_source_location location)
{
    if ((context->source == GG_SOURCE_PROCESS ||
         context->source == GG_SOURCE_NETWORK) && !context->has_outcome)
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_WARNING, location,
                   "process/network rule does not constrain event.outcome");
    if (context->source == GG_SOURCE_NETWORK && context->has_connect &&
        !context->has_network_selector)
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_WARNING, location,
                   "connect rule does not constrain address or port");
    if (context->has_process_name && !context->has_other_selector)
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_WARNING, location,
                   "rule relies only on process.name");
    if (context->has_command_line && !context->has_truncation_guard)
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_WARNING, location,
                   "command-line rule does not check arguments_truncated");
    if (context->source == GG_SOURCE_FILE && context->has_file_directory &&
        !context->has_file_name)
        diagnostic(context->diagnostics, GG_DIAGNOSTIC_WARNING, location,
                   "file rule constrains a directory without a filename");
}

static bool compile_step(struct builder *builder,
                         struct gg_diagnostics *diagnostics,
                         const struct gg_sequence_syntax *sequence,
                         size_t step_index,
                         const struct gg_sequence_step_syntax *syntax_step,
                         struct gg_compiled_rule *rule)
{
    struct gg_compiled_step *step;
    struct compile_context context = {
        .builder = builder, .diagnostics = diagnostics, .sequence = sequence,
        .source = syntax_step->match.source, .current_step = step_index,
    };
    struct compiled_value root;

    if (!append_step(builder, &step))
        return false;
    step->source = syntax_step->match.source;
    if (!append_string(builder, &syntax_step->name,
                       &step->name_offset, &step->name_size))
        return false;
    root = compile_expression(&context, syntax_step->match.condition, true);
    if (root.type != GG_VALUE_BOOL || root.node == GG_NODE_NONE) {
        if (!gg_diagnostics_have_errors(diagnostics))
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                       syntax_step->match.location,
                       "rule condition must be boolean");
        return false;
    }
    if (sequence && step_index > 0 && !context.positive_join) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                   syntax_step->match.location,
                   "sequence step requires a positive object relationship");
        return false;
    }
    step->root_node = root.node;
    context.capabilities |= syntax_step->match.source == GG_SOURCE_FILE ? GG_CAP_FILE :
                            syntax_step->match.source == GG_SOURCE_PROCESS ? GG_CAP_PROCESS :
                            GG_CAP_NETWORK;
    lint_step(&context, syntax_step->match.location);
    rule->capabilities |= context.capabilities;
    builder->capabilities |= context.capabilities;
    return true;
}

static bool unique_steps(const struct gg_sequence_syntax *sequence,
                         struct gg_diagnostics *diagnostics)
{
    size_t left, right;
    for (left = 0; left < sequence->step_count; left++)
        for (right = left + 1; right < sequence->step_count; right++)
            if (same_text(&sequence->steps[left].name,
                          &sequence->steps[right].name)) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           sequence->steps[right].match.location,
                           "duplicate sequence step name");
                return false;
            }
    return true;
}

static bool compile_rule(struct builder *builder,
                         struct gg_diagnostics *diagnostics,
                         const struct gg_rule_syntax *syntax)
{
    struct gg_compiled_rule *rules, *rule;
    int created, modified;
    size_t index;

    if (!valid_utf8(&syntax->author) || !valid_utf8(&syntax->title) ||
        !valid_utf8(&syntax->description)) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, syntax->location,
                   "rule metadata must be valid UTF-8");
        return false;
    }
    for (index = 0; index < syntax->tag_count; index++) {
        if (!valid_utf8(&syntax->tags[index])) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, syntax->location,
                       "rule tags must be valid UTF-8");
            return false;
        }
    }
    if (!valid_date(&syntax->created, &created) ||
        !valid_date(&syntax->modified, &modified) || modified < created) {
        diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, syntax->location,
                   "created/modified dates are invalid or out of order");
        return false;
    }
    rules = realloc(builder->rules, (builder->rule_count + 1) * sizeof(*rules));
    if (!rules)
        return false;
    builder->rules = rules;
    rule = &rules[builder->rule_count++];
    memset(rule, 0, sizeof(*rule));
    rule->severity = syntax->severity;
    rule->confidence = syntax->confidence;
    rule->is_sequence = syntax->is_sequence;
    rule->first_step = (uint32_t)builder->step_count;
    if (!append_string(builder, &syntax->identifier, &rule->identifier_offset,
                       &rule->identifier_size) ||
        !append_string(builder, &syntax->author, &rule->author_offset,
                       &rule->author_size) ||
        !append_string(builder, &syntax->title, &rule->title_offset,
                       &rule->title_size) ||
        !append_string(builder, &syntax->description,
                       &rule->description_offset, &rule->description_size))
        return false;
    if (syntax->is_sequence) {
        const struct gg_sequence_syntax *sequence = &syntax->body.sequence;
        if (!sequence->window_ns || sequence->window_ns > GG_MAX_SEQUENCE_WINDOW_NS) {
            diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR, sequence->location,
                       "sequence window must be at most 10 minutes");
            return false;
        }
        if (!unique_steps(sequence, diagnostics))
            return false;
        rule->window_ns = sequence->window_ns;
        rule->step_count = (uint32_t)sequence->step_count;
        for (index = 0; index < sequence->step_count; index++)
            if (!compile_step(builder, diagnostics, sequence, index,
                              &sequence->steps[index], rule))
                return false;
    } else {
        struct gg_sequence_step_syntax step = {
            .match = syntax->body.match,
        };
        rule->step_count = 1;
        if (!compile_step(builder, diagnostics, NULL, 0, &step, rule))
            return false;
    }
    return true;
}

static void free_builder(struct builder *builder)
{
    free(builder->rules);
    free(builder->steps);
    free(builder->nodes);
    free(builder->strings);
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
    size_t strings_offset = align_size(nodes_offset +
        builder->node_count * sizeof(*builder->nodes), 8);
    size_t total = strings_offset + builder->string_size;
    struct gg_rule_image *image;
    size_t index;

    if (total > UINT32_MAX)
        return NULL;
    image = calloc(1, total);
    if (!image)
        return NULL;
    image->magic = GG_RULE_IMAGE_MAGIC;
    image->version = 1;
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
    image->capabilities = builder->capabilities;
    for (index = 0; index < builder->rule_count; index++) {
        struct gg_compiled_rule *rule = &builder->rules[index];
        if (rule->identifier_size) rule->identifier_offset += image->strings_offset;
        if (rule->author_size) rule->author_offset += image->strings_offset;
        if (rule->title_size) rule->title_offset += image->strings_offset;
        if (rule->description_size) rule->description_offset += image->strings_offset;
    }
    for (index = 0; index < builder->step_count; index++)
        if (builder->steps[index].name_size)
            builder->steps[index].name_offset += image->strings_offset;
    for (index = 0; index < builder->node_count; index++)
        if (builder->nodes[index].value_size)
            builder->nodes[index].value_offset += image->strings_offset;
    memcpy((uint8_t *)image + rules_offset, builder->rules,
           builder->rule_count * sizeof(*builder->rules));
    memcpy((uint8_t *)image + steps_offset, builder->steps,
           builder->step_count * sizeof(*builder->steps));
    memcpy((uint8_t *)image + nodes_offset, builder->nodes,
           builder->node_count * sizeof(*builder->nodes));
    memcpy((uint8_t *)image + strings_offset, builder->strings,
           builder->string_size);
    return image;
}

int gg_rules_compile(const struct gg_syntax_pack *syntax,
                     struct gg_rule_image **out,
                     struct gg_diagnostics *diagnostics)
{
    struct builder builder = {0};
    size_t rule, other;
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
        for (other = 0; other < rule; other++)
            if (same_text(&syntax->rules[rule].identifier,
                          &syntax->rules[other].identifier)) {
                diagnostic(diagnostics, GG_DIAGNOSTIC_ERROR,
                           syntax->rules[rule].location,
                           "duplicate rule identifier");
                free_builder(&builder);
                return -1;
            }
        if (!compile_rule(&builder, diagnostics, &syntax->rules[rule])) {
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
