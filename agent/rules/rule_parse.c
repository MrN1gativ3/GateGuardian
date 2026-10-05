#include "rules_internal.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum token_kind {
    TOK_EOF, TOK_IDENTIFIER, TOK_STRING, TOK_NUMBER,
    TOK_LBRACE, TOK_RBRACE, TOK_LBRACKET, TOK_RBRACKET,
    TOK_SEMICOLON, TOK_COMMA, TOK_DOT, TOK_EQUAL, TOK_AND_AND,
};

struct token {
    enum token_kind kind;
    const uint8_t *start;
    size_t size;
    struct gg_source_location location;
};

struct parser {
    const uint8_t *data;
    size_t size, offset;
    uint32_t line, column;
    struct token token;
    struct gg_diagnostics *diagnostics;
    bool failed;
};

static void free_text(struct gg_text *text)
{
    free(text->data);
    *text = (struct gg_text){0};
}

static void report(struct parser *parser, struct gg_source_location location,
                   const char *format, ...)
{
    struct gg_diagnostic *diagnostic;
    va_list arguments;

    if (parser->failed)
        return;
    parser->failed = true;
    if (!parser->diagnostics ||
        parser->diagnostics->count >= GG_MAX_DIAGNOSTICS)
        return;
    diagnostic = &parser->diagnostics->items[parser->diagnostics->count++];
    diagnostic->level = GG_DIAGNOSTIC_ERROR;
    diagnostic->location = location;
    va_start(arguments, format);
    vsnprintf(diagnostic->message, sizeof(diagnostic->message), format,
              arguments);
    va_end(arguments);
}

static struct gg_source_location current_location(const struct parser *parser)
{
    return (struct gg_source_location){parser->offset, parser->line,
                                       parser->column};
}

static void advance_byte(struct parser *parser)
{
    if (parser->offset >= parser->size)
        return;
    if (parser->data[parser->offset++] == '\n') {
        parser->line++;
        parser->column = 1;
    } else {
        parser->column++;
    }
}

static void skip_space(struct parser *parser)
{
    for (;;) {
        while (parser->offset < parser->size &&
               isspace((unsigned char)parser->data[parser->offset]))
            advance_byte(parser);
        if (parser->offset >= parser->size ||
            parser->data[parser->offset] != '#')
            return;
        while (parser->offset < parser->size &&
               parser->data[parser->offset] != '\n')
            advance_byte(parser);
    }
}

static void next_token(struct parser *parser)
{
    struct token token = {0};
    uint8_t byte;

    skip_space(parser);
    token.location = current_location(parser);
    token.start = parser->data + parser->offset;
    if (parser->offset >= parser->size) {
        parser->token = token;
        return;
    }
    byte = parser->data[parser->offset];
    if (isalpha(byte) || byte == '_') {
        token.kind = TOK_IDENTIFIER;
        do { advance_byte(parser); }
        while (parser->offset < parser->size &&
               (isalnum(parser->data[parser->offset]) ||
                parser->data[parser->offset] == '_'));
    } else if (isdigit(byte) ||
               (byte == '-' && parser->offset + 1 < parser->size &&
                isdigit(parser->data[parser->offset + 1]))) {
        token.kind = TOK_NUMBER;
        advance_byte(parser);
        while (parser->offset < parser->size &&
               isdigit(parser->data[parser->offset]))
            advance_byte(parser);
    } else if (byte == '"') {
        token.kind = TOK_STRING;
        advance_byte(parser);
        token.start = parser->data + parser->offset;
        while (parser->offset < parser->size &&
               parser->data[parser->offset] != '"') {
            if (parser->data[parser->offset] == '\n' ||
                parser->data[parser->offset] == '\r') {
                report(parser, token.location, "newline in string literal");
                break;
            }
            if (parser->data[parser->offset] == '\\' &&
                parser->offset + 1 < parser->size)
                advance_byte(parser);
            advance_byte(parser);
        }
        token.size = (size_t)(parser->data + parser->offset - token.start);
        if (!parser->failed && parser->offset >= parser->size)
            report(parser, token.location, "unterminated string literal");
        if (parser->offset < parser->size)
            advance_byte(parser);
        parser->token = token;
        return;
    } else {
        advance_byte(parser);
        switch (byte) {
        case '{': token.kind = TOK_LBRACE; break;
        case '}': token.kind = TOK_RBRACE; break;
        case '[': token.kind = TOK_LBRACKET; break;
        case ']': token.kind = TOK_RBRACKET; break;
        case ';': token.kind = TOK_SEMICOLON; break;
        case ',': token.kind = TOK_COMMA; break;
        case '.': token.kind = TOK_DOT; break;
        case '=': token.kind = TOK_EQUAL; break;
        case '&':
            if (parser->offset < parser->size &&
                parser->data[parser->offset] == '&') {
                advance_byte(parser);
                token.kind = TOK_AND_AND;
            } else {
                report(parser, token.location, "expected '&&'");
            }
            break;
        default:
            report(parser, token.location, "unexpected byte 0x%02x", byte);
        }
    }
    token.size = (size_t)(parser->data + parser->offset - token.start);
    parser->token = token;
}

static bool word(const struct parser *parser, const char *value)
{
    size_t size = strlen(value);
    return parser->token.kind == TOK_IDENTIFIER &&
           parser->token.size == size &&
           memcmp(parser->token.start, value, size) == 0;
}

static bool take_word(struct parser *parser, const char *value)
{
    if (!word(parser, value))
        return false;
    next_token(parser);
    return true;
}

static bool take(struct parser *parser, enum token_kind kind)
{
    if (parser->token.kind != kind)
        return false;
    next_token(parser);
    return true;
}

static bool expect(struct parser *parser, enum token_kind kind,
                   const char *description)
{
    if (take(parser, kind))
        return true;
    report(parser, parser->token.location, "expected %s", description);
    return false;
}

static bool copy_token(struct parser *parser, struct gg_text *text,
                       size_t limit)
{
    if (parser->token.size > limit) {
        report(parser, parser->token.location, "value exceeds %zu bytes", limit);
        return false;
    }
    text->data = malloc(parser->token.size + 1);
    if (!text->data) {
        report(parser, parser->token.location, "out of memory");
        return false;
    }
    memcpy(text->data, parser->token.start, parser->token.size);
    text->data[parser->token.size] = 0;
    text->size = parser->token.size;
    return true;
}

static bool decode_string(struct parser *parser, struct gg_text *text)
{
    size_t read, written = 0;

    if (parser->token.kind != TOK_STRING) {
        report(parser, parser->token.location, "expected string");
        return false;
    }
    if (parser->token.size > GG_MAX_STRING_BYTES) {
        report(parser, parser->token.location, "string exceeds limit");
        return false;
    }
    text->data = malloc(parser->token.size + 1);
    if (!text->data) {
        report(parser, parser->token.location, "out of memory");
        return false;
    }
    for (read = 0; read < parser->token.size; read++) {
        uint8_t byte = parser->token.start[read];
        if (byte != '\\') {
            text->data[written++] = byte;
            continue;
        }
        if (++read >= parser->token.size) {
            report(parser, parser->token.location, "incomplete escape");
            goto fail;
        }
        byte = parser->token.start[read];
        if (byte == 'n') byte = '\n';
        else if (byte == 'r') byte = '\r';
        else if (byte == 't') byte = '\t';
        else if (byte != '"' && byte != '\\') {
            report(parser, parser->token.location, "unsupported escape");
            goto fail;
        }
        text->data[written++] = byte;
    }
    text->data[written] = 0;
    text->size = written;
    next_token(parser);
    return true;
fail:
    free_text(text);
    return false;
}

static bool parse_source(struct parser *parser, enum gg_source_kind *source)
{
    if (take_word(parser, "file")) *source = GG_SOURCE_FILE;
    else if (take_word(parser, "process")) *source = GG_SOURCE_PROCESS;
    else if (take_word(parser, "network")) *source = GG_SOURCE_NETWORK;
    else {
        report(parser, parser->token.location,
               "expected event class 'file', 'process', or 'network'");
        return false;
    }
    return true;
}

static bool parse_field(struct parser *parser, struct gg_text *field)
{
    if (parser->token.kind != TOK_IDENTIFIER ||
        !copy_token(parser, field, GG_MAX_IDENTIFIER_BYTES)) {
        if (!parser->failed)
            report(parser, parser->token.location, "expected attribute");
        return false;
    }
    next_token(parser);
    if (take(parser, TOK_DOT)) {
        size_t old = field->size, added;
        uint8_t *data;
        if (parser->token.kind != TOK_IDENTIFIER) {
            report(parser, parser->token.location,
                   "expected attribute component");
            return false;
        }
        added = parser->token.size;
        if (old + added + 1 > GG_MAX_IDENTIFIER_BYTES) {
            report(parser, parser->token.location, "attribute is too long");
            return false;
        }
        data = realloc(field->data, old + added + 2);
        if (!data) {
            report(parser, parser->token.location, "out of memory");
            return false;
        }
        field->data = data;
        data[old] = '.';
        memcpy(data + old + 1, parser->token.start, added);
        data[old + added + 1] = 0;
        field->size = old + added + 1;
        next_token(parser);
        if (parser->token.kind == TOK_DOT) {
            report(parser, parser->token.location,
                   "attributes may contain one dot");
            return false;
        }
    }
    return true;
}

static bool parse_scalar(struct parser *parser, struct gg_syntax_value *value)
{
    char buffer[64], *end;

    value->location = parser->token.location;
    if (parser->token.kind == TOK_STRING) {
        value->kind = GG_SYNTAX_STRING;
        return decode_string(parser, &value->text);
    }
    if (parser->token.kind == TOK_NUMBER) {
        if (parser->token.size >= sizeof(buffer)) {
            report(parser, parser->token.location, "integer is too long");
            return false;
        }
        memcpy(buffer, parser->token.start, parser->token.size);
        buffer[parser->token.size] = 0;
        errno = 0;
        value->integer = strtoll(buffer, &end, 10);
        if (errno || *end) {
            report(parser, parser->token.location, "invalid integer");
            return false;
        }
        value->kind = GG_SYNTAX_INTEGER;
        next_token(parser);
        return true;
    }
    if (word(parser, "true") || word(parser, "false")) {
        value->kind = GG_SYNTAX_BOOLEAN;
        value->boolean = word(parser, "true");
        next_token(parser);
        return true;
    }
    report(parser, parser->token.location,
           "expected string, integer, or boolean");
    return false;
}

static bool append_value(struct parser *parser,
                         struct gg_predicate_syntax *predicate)
{
    struct gg_syntax_value *values;
    if (predicate->value_count >= GG_MAX_LIST_ITEMS) {
        report(parser, parser->token.location, "list exceeds %u values",
               GG_MAX_LIST_ITEMS);
        return false;
    }
    values = realloc(predicate->values,
                     (predicate->value_count + 1) * sizeof(*values));
    if (!values) {
        report(parser, parser->token.location, "out of memory");
        return false;
    }
    predicate->values = values;
    memset(&values[predicate->value_count], 0,
           sizeof(values[predicate->value_count]));
    if (!parse_scalar(parser, &values[predicate->value_count]))
        return false;
    predicate->value_count++;
    return true;
}

static bool parse_value(struct parser *parser,
                        struct gg_predicate_syntax *predicate)
{
    enum token_kind separator = TOK_EOF;
    if (!take(parser, TOK_LBRACKET))
        return append_value(parser, predicate);
    if (parser->token.kind == TOK_RBRACKET) {
        report(parser, parser->token.location, "value list cannot be empty");
        return false;
    }
    if (!append_value(parser, predicate))
        return false;
    while (parser->token.kind == TOK_COMMA ||
           parser->token.kind == TOK_AND_AND) {
        enum token_kind current = parser->token.kind;
        if (separator != TOK_EOF && separator != current) {
            report(parser, parser->token.location,
                   "cannot mix ',' and '&&' in one list");
            return false;
        }
        separator = current;
        next_token(parser);
        if (!append_value(parser, predicate))
            return false;
    }
    predicate->require_all = separator == TOK_AND_AND;
    return expect(parser, TOK_RBRACKET, "']'");
}

static bool parse_predicate_block(struct parser *parser,
                                  struct gg_match_syntax *block)
{
    if (!parse_source(parser, &block->source) ||
        !expect(parser, TOK_LBRACE, "'{'") )
        return false;
    block->location = parser->token.location;
    while (!parser->failed && parser->token.kind != TOK_RBRACE) {
        struct gg_predicate_syntax *predicates;
        struct gg_predicate_syntax *predicate;
        if (block->predicate_count >= GG_MAX_EXPRESSION_NODES) {
            report(parser, parser->token.location,
                   "block exceeds %u predicates", GG_MAX_EXPRESSION_NODES);
            return false;
        }
        predicates = realloc(block->predicates,
            (block->predicate_count + 1) * sizeof(*predicates));
        if (!predicates) {
            report(parser, parser->token.location, "out of memory");
            return false;
        }
        block->predicates = predicates;
        predicate = &predicates[block->predicate_count++];
        memset(predicate, 0, sizeof(*predicate));
        predicate->location = parser->token.location;
        if (!parse_field(parser, &predicate->field) ||
            !expect(parser, TOK_EQUAL, "'='") ||
            !parse_value(parser, predicate) ||
            !expect(parser, TOK_SEMICOLON, "';'"))
            return false;
    }
    if (!block->predicate_count) {
        report(parser, block->location, "predicate block cannot be empty");
        return false;
    }
    return expect(parser, TOK_RBRACE, "'}'");
}

static bool parse_string_list(struct parser *parser, struct gg_text **items,
                              size_t *count)
{
    if (!expect(parser, TOK_LBRACKET, "'['"))
        return false;
    while (!parser->failed && parser->token.kind != TOK_RBRACKET) {
        struct gg_text *values;
        if (*count >= GG_MAX_TAGS) {
            report(parser, parser->token.location, "list exceeds %u strings",
                   GG_MAX_TAGS);
            return false;
        }
        values = realloc(*items, (*count + 1) * sizeof(*values));
        if (!values) {
            report(parser, parser->token.location, "out of memory");
            return false;
        }
        *items = values;
        memset(&values[*count], 0, sizeof(values[*count]));
        if (!decode_string(parser, &values[*count]))
            return false;
        (*count)++;
        if (!take(parser, TOK_COMMA))
            break;
    }
    return expect(parser, TOK_RBRACKET, "']'");
}

static bool enum_value(struct parser *parser, const char *const *names,
                       size_t count, int *value)
{
    size_t index;
    for (index = 0; index < count; index++) {
        if (word(parser, names[index])) {
            *value = (int)index;
            next_token(parser);
            return true;
        }
    }
    report(parser, parser->token.location, "invalid enum value");
    return false;
}

static bool parse_metadata(struct parser *parser, struct gg_rule_syntax *rule)
{
    unsigned present = 0;
    if (!expect(parser, TOK_LBRACE, "'{'") )
        return false;
    while (!parser->failed && parser->token.kind != TOK_RBRACE) {
        unsigned field;
        if (take_word(parser, "id")) {
            field = 1u;
            if ((present & field) || !decode_string(parser, &rule->metadata_id))
                goto duplicate_or_fail;
        } else if (take_word(parser, "author")) {
            field = 2u;
            if ((present & field) || !decode_string(parser, &rule->author))
                goto duplicate_or_fail;
        } else if (take_word(parser, "severity")) {
            static const char *const names[] = {
                "info", "low", "medium", "high", "critical"
            };
            int value;
            field = 4u;
            if ((present & field) || !enum_value(parser, names, 5, &value))
                goto duplicate_or_fail;
            rule->severity = (enum gg_severity)value;
        } else if (take_word(parser, "confidence")) {
            static const char *const names[] = {"low", "medium", "high"};
            int value;
            field = 8u;
            if ((present & field) || !enum_value(parser, names, 3, &value))
                goto duplicate_or_fail;
            rule->confidence = (enum gg_confidence)value;
        } else if (take_word(parser, "mitre")) {
            field = 16u;
            if ((present & field) ||
                !parse_string_list(parser, &rule->mitre, &rule->mitre_count))
                goto duplicate_or_fail;
        } else {
            report(parser, parser->token.location,
                   "unknown Metadata field");
            return false;
        }
        present |= field;
        if (!expect(parser, TOK_SEMICOLON, "';'"))
            return false;
        continue;
duplicate_or_fail:
        if (!parser->failed)
            report(parser, parser->token.location,
                   "duplicate Metadata field");
        return false;
    }
    if (!expect(parser, TOK_RBRACE, "'}'"))
        return false;
    if (present != 31u) {
        report(parser, parser->token.location,
               "Metadata requires id, author, severity, confidence, and mitre");
        return false;
    }
    return true;
}

static bool append_block(struct parser *parser,
                         struct gg_match_syntax **blocks, size_t *count)
{
    struct gg_match_syntax *values;
    if (*count >= GG_MAX_RULE_STEPS) {
        report(parser, parser->token.location, "too many rule blocks");
        return false;
    }
    values = realloc(*blocks, (*count + 1) * sizeof(*values));
    if (!values) {
        report(parser, parser->token.location, "out of memory");
        return false;
    }
    *blocks = values;
    memset(&values[*count], 0, sizeof(values[*count]));
    if (!parse_predicate_block(parser, &values[*count]))
        return false;
    (*count)++;
    return true;
}

static bool parse_actions(struct parser *parser, struct gg_rule_syntax *rule)
{
    if (!expect(parser, TOK_LBRACE, "'{'") )
        return false;
    while (!parser->failed && parser->token.kind != TOK_RBRACE) {
        uint8_t action;
        if (take_word(parser, "alert")) action = GG_ACTION_ALERT;
        else if (take_word(parser, "block")) action = GG_ACTION_BLOCK;
        else {
            report(parser, parser->token.location,
                   "expected action 'alert' or 'block'");
            return false;
        }
        if (rule->actions & action) {
            report(parser, parser->token.location, "duplicate action");
            return false;
        }
        rule->actions |= action;
        if (!expect(parser, TOK_SEMICOLON, "';'"))
            return false;
    }
    if (!rule->actions) {
        report(parser, parser->token.location,
               "Action requires alert or block");
        return false;
    }
    return expect(parser, TOK_RBRACE, "'}'");
}

static bool parse_rule(struct parser *parser, struct gg_rule_syntax *rule)
{
    bool has_action = false;
    rule->location = parser->token.location;
    if (parser->token.kind != TOK_IDENTIFIER ||
        !copy_token(parser, &rule->identifier, GG_MAX_IDENTIFIER_BYTES)) {
        if (!parser->failed)
            report(parser, parser->token.location, "expected rule name");
        return false;
    }
    next_token(parser);
    if (!expect(parser, TOK_LBRACE, "'{'") )
        return false;
    if (!take_word(parser, "Metadata")) {
        report(parser, parser->token.location,
               "rule must begin with Metadata block");
        return false;
    }
    if (!parse_metadata(parser, rule))
        return false;
    if (!take_word(parser, "Match")) {
        report(parser, parser->token.location,
               "Metadata must be followed by Match block");
        return false;
    }
    if (!parse_predicate_block(parser, &rule->match))
        return false;
    while (!parser->failed && parser->token.kind != TOK_RBRACE) {
        if (take_word(parser, "Exclude")) {
            if (has_action || !append_block(parser, &rule->excludes,
                                            &rule->exclude_count))
                return false;
        } else if (take_word(parser, "Next")) {
            if (has_action || !append_block(parser, &rule->next,
                                            &rule->next_count))
                return false;
        } else if (take_word(parser, "Action")) {
            if (has_action || !parse_actions(parser, rule)) {
                if (!parser->failed)
                    report(parser, parser->token.location,
                           "duplicate Action block");
                return false;
            }
            has_action = true;
        } else {
            report(parser, parser->token.location,
                   "expected Exclude, Next, or Action block");
            return false;
        }
    }
    if (!has_action) {
        report(parser, parser->token.location, "rule is missing Action block");
        return false;
    }
    return expect(parser, TOK_RBRACE, "'}'");
}

static void free_match(struct gg_match_syntax *match)
{
    size_t predicate, value;
    for (predicate = 0; predicate < match->predicate_count; predicate++) {
        struct gg_predicate_syntax *item = &match->predicates[predicate];
        free_text(&item->field);
        for (value = 0; value < item->value_count; value++)
            free_text(&item->values[value].text);
        free(item->values);
    }
    free(match->predicates);
    *match = (struct gg_match_syntax){0};
}

static void free_rule(struct gg_rule_syntax *rule)
{
    size_t index;
    free_text(&rule->identifier);
    free_text(&rule->metadata_id);
    free_text(&rule->author);
    for (index = 0; index < rule->mitre_count; index++)
        free_text(&rule->mitre[index]);
    free(rule->mitre);
    free_match(&rule->match);
    for (index = 0; index < rule->exclude_count; index++)
        free_match(&rule->excludes[index]);
    free(rule->excludes);
    for (index = 0; index < rule->next_count; index++)
        free_match(&rule->next[index]);
    free(rule->next);
}

void gg_syntax_pack_free(struct gg_syntax_pack *pack)
{
    size_t index;
    if (!pack)
        return;
    for (index = 0; index < pack->rule_count; index++)
        free_rule(&pack->rules[index]);
    free(pack->rules);
    free(pack);
}

int gg_rules_parse(const char *name, const uint8_t *data, size_t size,
                   struct gg_syntax_pack **out,
                   struct gg_diagnostics *diagnostics)
{
    struct parser parser = {
        .data = data, .size = size, .line = 1, .column = 1,
        .diagnostics = diagnostics,
    };
    struct gg_syntax_pack *pack;
    (void)name;
    if (!out || !diagnostics || (!data && size))
        return -1;
    *out = NULL;
    diagnostics->count = 0;
    pack = calloc(1, sizeof(*pack));
    if (!pack)
        return -1;
    next_token(&parser);
    if (!take_word(&parser, "version") ||
        parser.token.kind != TOK_NUMBER || parser.token.size != 1 ||
        parser.token.start[0] != '1') {
        report(&parser, parser.token.location,
               "expected language version 1");
        goto fail;
    }
    pack->version = 1;
    next_token(&parser);
    if (!expect(&parser, TOK_SEMICOLON, "';'"))
        goto fail;
    while (!parser.failed && parser.token.kind != TOK_EOF) {
        struct gg_rule_syntax *rules;
        if (!take_word(&parser, "rule")) {
            report(&parser, parser.token.location, "expected rule");
            goto fail;
        }
        if (pack->rule_count >= GG_MAX_RULES) {
            report(&parser, parser.token.location, "too many rules");
            goto fail;
        }
        rules = realloc(pack->rules,
                        (pack->rule_count + 1) * sizeof(*rules));
        if (!rules) {
            report(&parser, parser.token.location, "out of memory");
            goto fail;
        }
        pack->rules = rules;
        memset(&rules[pack->rule_count], 0, sizeof(rules[pack->rule_count]));
        if (!parse_rule(&parser, &rules[pack->rule_count]))
            goto fail;
        pack->rule_count++;
    }
    if (!pack->rule_count) {
        report(&parser, parser.token.location,
               "rule pack requires at least one rule");
        goto fail;
    }
    *out = pack;
    return 0;
fail:
    gg_syntax_pack_free(pack);
    return -1;
}
