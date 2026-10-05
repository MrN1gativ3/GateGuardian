#include "rules_internal.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum token_kind {
    TOK_EOF, TOK_IDENTIFIER, TOK_STRING, TOK_NUMBER, TOK_DOLLAR,
    TOK_LBRACE, TOK_RBRACE, TOK_LPAREN, TOK_RPAREN, TOK_LBRACKET,
    TOK_RBRACKET, TOK_SEMICOLON, TOK_COLON, TOK_COMMA, TOK_DOT,
    TOK_EQUAL, TOK_NOT_EQUAL, TOK_LESS, TOK_LESS_EQUAL,
    TOK_GREATER, TOK_GREATER_EQUAL
};

struct token {
    enum token_kind kind;
    const uint8_t *start;
    size_t size;
    struct gg_source_location location;
};

struct parser {
    const char *name;
    const uint8_t *data;
    size_t size, offset;
    uint32_t line, column;
    struct token token;
    struct gg_diagnostics *diagnostics;
    size_t expression_nodes;
    bool failed;
};

static void free_expression(struct gg_expression *expression);

static void report(struct parser *parser, struct gg_source_location location,
                   const char *format, ...)
{
    va_list arguments;
    struct gg_diagnostic *diagnostic;

    if (parser->failed)
        return;
    parser->failed = true;
    if (!parser->diagnostics || parser->diagnostics->count >= GG_MAX_DIAGNOSTICS)
        return;
    diagnostic = &parser->diagnostics->items[parser->diagnostics->count++];
    diagnostic->level = GG_DIAGNOSTIC_ERROR;
    diagnostic->location = location;
    va_start(arguments, format);
    vsnprintf(diagnostic->message, sizeof(diagnostic->message), format, arguments);
    va_end(arguments);
}

static struct gg_source_location location(const struct parser *parser)
{
    return (struct gg_source_location){parser->offset, parser->line, parser->column};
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
        if (parser->offset >= parser->size || parser->data[parser->offset] != '#')
            return;
        while (parser->offset < parser->size && parser->data[parser->offset] != '\n')
            advance_byte(parser);
    }
}

static void next_token(struct parser *parser)
{
    struct token token = {0};
    uint8_t byte;

    skip_space(parser);
    token.location = location(parser);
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
               (isalnum(parser->data[parser->offset]) || parser->data[parser->offset] == '_'));
    } else if (isdigit(byte) ||
               (byte == '-' && parser->offset + 1 < parser->size &&
                isdigit(parser->data[parser->offset + 1]))) {
        token.kind = TOK_NUMBER;
        if (byte == '-')
            advance_byte(parser);
        do { advance_byte(parser); }
        while (parser->offset < parser->size &&
               (isalnum(parser->data[parser->offset]) || parser->data[parser->offset] == 'x' ||
                parser->data[parser->offset] == 'X'));
    } else if (byte == '"') {
        token.kind = TOK_STRING;
        advance_byte(parser);
        token.start = parser->data + parser->offset;
        while (parser->offset < parser->size && parser->data[parser->offset] != '"') {
            if (parser->data[parser->offset] == '\n' || parser->data[parser->offset] == '\r') {
                report(parser, token.location, "newline in string literal");
                break;
            }
            if (parser->data[parser->offset] == '\\' && parser->offset + 1 < parser->size)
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
        case '$': token.kind = TOK_DOLLAR; break;
        case '{': token.kind = TOK_LBRACE; break;
        case '}': token.kind = TOK_RBRACE; break;
        case '(': token.kind = TOK_LPAREN; break;
        case ')': token.kind = TOK_RPAREN; break;
        case '[': token.kind = TOK_LBRACKET; break;
        case ']': token.kind = TOK_RBRACKET; break;
        case ';': token.kind = TOK_SEMICOLON; break;
        case ':': token.kind = TOK_COLON; break;
        case ',': token.kind = TOK_COMMA; break;
        case '.': token.kind = TOK_DOT; break;
        case '=':
            if (parser->offset < parser->size && parser->data[parser->offset] == '=') {
                advance_byte(parser); token.kind = TOK_EQUAL;
            } else report(parser, token.location, "expected '=='");
            break;
        case '!':
            if (parser->offset < parser->size && parser->data[parser->offset] == '=') {
                advance_byte(parser); token.kind = TOK_NOT_EQUAL;
            } else report(parser, token.location, "expected '!='");
            break;
        case '<': token.kind = TOK_LESS;
            if (parser->offset < parser->size && parser->data[parser->offset] == '=') {
                advance_byte(parser); token.kind = TOK_LESS_EQUAL;
            } break;
        case '>': token.kind = TOK_GREATER;
            if (parser->offset < parser->size && parser->data[parser->offset] == '=') {
                advance_byte(parser); token.kind = TOK_GREATER_EQUAL;
            } break;
        default: report(parser, token.location, "unexpected byte 0x%02x", byte);
        }
    }
    token.size = (size_t)(parser->data + parser->offset - token.start);
    parser->token = token;
}

static bool word(const struct parser *parser, const char *value)
{
    size_t size = strlen(value);
    return parser->token.kind == TOK_IDENTIFIER && parser->token.size == size &&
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

static bool expect(struct parser *parser, enum token_kind kind, const char *description)
{
    if (take(parser, kind))
        return true;
    report(parser, parser->token.location, "expected %s", description);
    return false;
}

static bool copy_token(struct parser *parser, struct gg_text *text, size_t limit)
{
    if (parser->token.size > limit) {
        report(parser, parser->token.location, "value exceeds %zu bytes", limit);
        return false;
    }
    text->data = malloc(parser->token.size + 1);
    if (!text->data) { report(parser, parser->token.location, "out of memory"); return false; }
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
        report(parser, parser->token.location, "string exceeds limit"); return false;
    }
    text->data = malloc(parser->token.size + 1);
    if (!text->data) { report(parser, parser->token.location, "out of memory"); return false; }
    for (read = 0; read < parser->token.size; read++) {
        unsigned value;
        uint8_t byte = parser->token.start[read];
        if (byte != '\\') { text->data[written++] = byte; continue; }
        if (++read >= parser->token.size) { report(parser, parser->token.location, "incomplete escape"); goto fail; }
        byte = parser->token.start[read];
        if (byte == 'n') byte = '\n'; else if (byte == 'r') byte = '\r';
        else if (byte == 't') byte = '\t';
        else if (byte == '"' || byte == '\\') { }
        else if (byte == 'x') {
            if (read + 2 >= parser->token.size ||
                sscanf((const char *)parser->token.start + read + 1, "%2x", &value) != 1) {
                report(parser, parser->token.location, "invalid hexadecimal escape"); goto fail;
            }
            byte = (uint8_t)value; read += 2;
        } else { report(parser, parser->token.location, "unsupported escape"); goto fail; }
        text->data[written++] = byte;
    }
    text->data[written] = 0; text->size = written; next_token(parser); return true;
fail:
    free(text->data); *text = (struct gg_text){0}; return false;
}

static struct gg_expression *new_expression(struct parser *parser,
                                            enum gg_expression_kind kind,
                                            struct gg_source_location loc)
{
    struct gg_expression *expression;
    if (++parser->expression_nodes > GG_MAX_EXPRESSION_NODES) {
        report(parser, loc, "expression exceeds %u nodes", GG_MAX_EXPRESSION_NODES); return NULL;
    }
    expression = calloc(1, sizeof(*expression));
    if (!expression) { report(parser, loc, "out of memory"); return NULL; }
    expression->kind = kind; expression->location = loc; return expression;
}

static struct gg_expression *parse_or(struct parser *parser, unsigned depth);

static struct gg_expression *parse_primary(struct parser *parser, unsigned depth)
{
    struct gg_source_location loc = parser->token.location;
    struct gg_expression *expression;
    bool reference = take(parser, TOK_DOLLAR);

    if (depth > GG_MAX_EXPRESSION_DEPTH) {
        report(parser, loc, "expression nesting exceeds %u", GG_MAX_EXPRESSION_DEPTH); return NULL;
    }
    if (!reference && take(parser, TOK_LPAREN)) {
        expression = parse_or(parser, depth + 1);
        if (!expect(parser, TOK_RPAREN, "')'")) { free_expression(expression); return NULL; }
        return expression;
    }
    if (!reference && take_word(parser, "exists")) {
        expression = new_expression(parser, GG_EXPRESSION_EXISTS, loc);
        if (!expression || !expect(parser, TOK_LPAREN, "'('") ||
            !(expression->left = parse_primary(parser, depth + 1)) ||
            !expect(parser, TOK_RPAREN, "')'")) { free_expression(expression); return NULL; }
        return expression;
    }
    if (!reference && take(parser, TOK_LBRACKET)) {
        expression = new_expression(parser, GG_EXPRESSION_LIST, loc);
        if (!expression) return NULL;
        while (!parser->failed && parser->token.kind != TOK_RBRACKET) {
            struct gg_expression *item = parse_primary(parser, depth + 1);
            struct gg_expression **items;
            if (!item || expression->item_count >= GG_MAX_LIST_ITEMS) {
                if (item) report(parser, loc, "list exceeds %u items", GG_MAX_LIST_ITEMS);
                free_expression(item); free_expression(expression); return NULL;
            }
            items = realloc(expression->items, (expression->item_count + 1) * sizeof(*items));
            if (!items) { free_expression(item); free_expression(expression); report(parser, loc, "out of memory"); return NULL; }
            expression->items = items; expression->items[expression->item_count++] = item;
            if (!take(parser, TOK_COMMA)) break;
        }
        if (!expression->item_count || !expect(parser, TOK_RBRACKET, "']'")) { free_expression(expression); return NULL; }
        return expression;
    }
    if (!reference && (word(parser, "ip") || word(parser, "cidr"))) {
        enum gg_literal_kind kind = word(parser, "ip") ? GG_LITERAL_IP : GG_LITERAL_CIDR;
        next_token(parser);
        expression = new_expression(parser, GG_EXPRESSION_LITERAL, loc);
        if (!expression || !decode_string(parser, &expression->text)) { free_expression(expression); return NULL; }
        expression->literal_kind = kind; return expression;
    }
    if (!reference && parser->token.kind == TOK_STRING) {
        expression = new_expression(parser, GG_EXPRESSION_LITERAL, loc);
        if (!expression || !decode_string(parser, &expression->text)) { free_expression(expression); return NULL; }
        expression->literal_kind = GG_LITERAL_STRING; return expression;
    }
    if (!reference && parser->token.kind == TOK_NUMBER) {
        char buffer[64], *end; long long value; size_t size = parser->token.size;
        expression = new_expression(parser, GG_EXPRESSION_LITERAL, loc);
        if (!expression || size >= sizeof(buffer)) { free_expression(expression); report(parser, loc, "number is too long"); return NULL; }
        memcpy(buffer, parser->token.start, size); buffer[size] = 0; errno = 0;
        value = strtoll(buffer, &end, 0);
        if (errno || end == buffer) { free_expression(expression); report(parser, loc, "invalid number"); return NULL; }
        if (*end) {
            uint64_t multiplier = !strcmp(end, "ms") ? 1000000ULL : !strcmp(end, "s") ? 1000000000ULL : !strcmp(end, "m") ? 60000000000ULL : !strcmp(end, "h") ? 3600000000000ULL : 0;
            if (!multiplier || value < 0 || (uint64_t)value > UINT64_MAX / multiplier) { free_expression(expression); report(parser, loc, "invalid duration"); return NULL; }
            expression->literal_kind = GG_LITERAL_DURATION; expression->duration_ns = (uint64_t)value * multiplier;
        } else { expression->literal_kind = GG_LITERAL_INTEGER; expression->integer = (int64_t)value; }
        next_token(parser); return expression;
    }
    if (!reference && (word(parser, "true") || word(parser, "false"))) {
        expression = new_expression(parser, GG_EXPRESSION_LITERAL, loc);
        if (!expression) return NULL;
        expression->literal_kind = GG_LITERAL_BOOLEAN; expression->boolean = word(parser, "true");
        next_token(parser); return expression;
    }
    if (parser->token.kind == TOK_IDENTIFIER) {
        expression = new_expression(parser, reference ? GG_EXPRESSION_REFERENCE : GG_EXPRESSION_FIELD, loc);
        if (!expression || !copy_token(parser, &expression->text, GG_MAX_STRING_BYTES)) { free_expression(expression); return NULL; }
        next_token(parser);
        while (take(parser, TOK_DOT)) {
            size_t old, added; uint8_t *data;
            if (parser->token.kind != TOK_IDENTIFIER) { free_expression(expression); report(parser, parser->token.location, "expected field component"); return NULL; }
            old = expression->text.size; added = parser->token.size;
            if (old + 1 + added > GG_MAX_STRING_BYTES) { free_expression(expression); report(parser, loc, "field is too long"); return NULL; }
            data = realloc(expression->text.data, old + added + 2);
            if (!data) { free_expression(expression); report(parser, loc, "out of memory"); return NULL; }
            expression->text.data = data; data[old] = '.';
            memcpy(data + old + 1, parser->token.start, added); data[old + added + 1] = 0;
            expression->text.size += added + 1; next_token(parser);
        }
        return expression;
    }
    report(parser, loc, "expected expression"); return NULL;
}

static struct gg_expression *unary(struct parser *parser, unsigned depth)
{
    struct gg_source_location loc = parser->token.location;
    struct gg_expression *expression;
    if (!take_word(parser, "not")) return parse_primary(parser, depth);
    expression = new_expression(parser, GG_EXPRESSION_UNARY, loc);
    if (!expression) return NULL;
    expression->operator = GG_OPERATOR_NOT; expression->left = unary(parser, depth + 1);
    if (!expression->left) { free_expression(expression); return NULL; }
    return expression;
}

static bool comparison_operator(struct parser *parser, enum gg_operator *operator)
{
    struct { enum token_kind token; enum gg_operator operator; } tokens[] = {
        {TOK_EQUAL, GG_OPERATOR_EQUAL}, {TOK_NOT_EQUAL, GG_OPERATOR_NOT_EQUAL},
        {TOK_LESS, GG_OPERATOR_LESS}, {TOK_LESS_EQUAL, GG_OPERATOR_LESS_EQUAL},
        {TOK_GREATER, GG_OPERATOR_GREATER}, {TOK_GREATER_EQUAL, GG_OPERATOR_GREATER_EQUAL}
    };
    size_t i;
    for (i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++)
        if (take(parser, tokens[i].token)) { *operator = tokens[i].operator; return true; }
    struct { const char *word; enum gg_operator operator; } words[] = {
        {"in", GG_OPERATOR_IN}, {"contains", GG_OPERATOR_CONTAINS},
        {"starts_with", GG_OPERATOR_STARTS_WITH}, {"ends_with", GG_OPERATOR_ENDS_WITH},
        {"matches", GG_OPERATOR_MATCHES}, {"under", GG_OPERATOR_UNDER}, {"overlaps", GG_OPERATOR_OVERLAPS}
    };
    for (i = 0; i < sizeof(words) / sizeof(words[0]); i++)
        if (take_word(parser, words[i].word)) { *operator = words[i].operator; return true; }
    return false;
}

static struct gg_expression *comparison(struct parser *parser, unsigned depth)
{
    struct gg_expression *left = unary(parser, depth), *expression;
    enum gg_operator operator;
    if (!left || !comparison_operator(parser, &operator)) return left;
    expression = new_expression(parser, GG_EXPRESSION_BINARY, left->location);
    if (!expression) { free_expression(left); return NULL; }
    expression->operator = operator; expression->left = left;
    expression->right = unary(parser, depth);
    if (!expression->right) { free_expression(expression); return NULL; }
    return expression;
}

static struct gg_expression *binary_chain(struct parser *parser, unsigned depth,
                                          bool is_and)
{
    struct gg_expression *left = is_and ? comparison(parser, depth) : binary_chain(parser, depth, true);
    const char *keyword = is_and ? "and" : "or";
    enum gg_operator operator = is_and ? GG_OPERATOR_AND : GG_OPERATOR_OR;
    while (left && take_word(parser, keyword)) {
        struct gg_expression *expression = new_expression(parser, GG_EXPRESSION_BINARY, left->location);
        if (!expression) { free_expression(left); return NULL; }
        expression->operator = operator; expression->left = left;
        expression->right = is_and ? comparison(parser, depth) : binary_chain(parser, depth, true);
        if (!expression->right) { free_expression(expression); return NULL; }
        left = expression;
    }
    return left;
}

static struct gg_expression *parse_or(struct parser *parser, unsigned depth)
{
    return binary_chain(parser, depth, false);
}

static bool parse_source(struct parser *parser, enum gg_source_kind *source)
{
    if (take_word(parser, "file")) *source = GG_SOURCE_FILE;
    else if (take_word(parser, "process")) *source = GG_SOURCE_PROCESS;
    else if (take_word(parser, "network")) *source = GG_SOURCE_NETWORK;
    else { report(parser, parser->token.location, "expected event source"); return false; }
    return true;
}

static bool parse_match(struct parser *parser, struct gg_match_syntax *match)
{
    match->location = parser->token.location; parser->expression_nodes = 0;
    if (!parse_source(parser, &match->source))
        return false;
    if (!take_word(parser, "where")) {
        report(parser, parser->token.location, "expected 'where'");
        return false;
    }
    return (match->condition = parse_or(parser, 1)) &&
           expect(parser, TOK_SEMICOLON, "';'");
}

static bool parse_duration(struct parser *parser, uint64_t *duration)
{
    struct gg_expression *literal;
    if (parser->token.kind != TOK_NUMBER) { report(parser, parser->token.location, "expected duration"); return false; }
    parser->expression_nodes = 0; literal = parse_primary(parser, 1);
    if (!literal) return false;
    if (literal->literal_kind != GG_LITERAL_DURATION) { report(parser, literal->location, "duration requires a unit"); free_expression(literal); return false; }
    *duration = literal->duration_ns; free_expression(literal); return true;
}

static bool parse_sequence(struct parser *parser, struct gg_sequence_syntax *sequence)
{
    sequence->location = parser->token.location;
    if (!take_word(parser, "within")) {
        report(parser, parser->token.location, "expected 'within'");
        return false;
    }
    if (!parse_duration(parser, &sequence->window_ns) ||
        !expect(parser, TOK_LBRACE, "'{'") )
        return false;
    while (!parser->failed && parser->token.kind != TOK_RBRACE) {
        struct gg_sequence_step_syntax *steps;
        struct gg_sequence_step_syntax *step;
        if (sequence->step_count >= GG_MAX_RULE_STEPS) { report(parser, parser->token.location, "sequence exceeds %u steps", GG_MAX_RULE_STEPS); return false; }
        steps = realloc(sequence->steps, (sequence->step_count + 1) * sizeof(*steps));
        if (!steps) { report(parser, parser->token.location, "out of memory"); return false; }
        sequence->steps = steps; step = &steps[sequence->step_count++]; memset(step, 0, sizeof(*step));
        if (parser->token.kind != TOK_IDENTIFIER || !copy_token(parser, &step->name, GG_MAX_IDENTIFIER_BYTES)) return false;
        next_token(parser);
        if (!expect(parser, TOK_COLON, "':'") || !parse_match(parser, &step->match)) return false;
    }
    if (!expect(parser, TOK_RBRACE, "'}'")) return false;
    if (sequence->step_count < 2) { report(parser, sequence->location, "sequence requires at least two steps"); return false; }
    return true;
}

static bool enum_value(struct parser *parser, const char *const *names,
                       size_t count, int *value)
{
    size_t i;
    for (i = 0; i < count; i++) if (word(parser, names[i])) { *value = (int)i; next_token(parser); return true; }
    report(parser, parser->token.location, "invalid value"); return false;
}

static bool parse_metadata(struct parser *parser, struct gg_rule_syntax *rule)
{
    struct gg_text *target = NULL;
    bool *present = NULL;
    if (word(parser, "title")) target = &rule->title;
    else if (word(parser, "description")) target = &rule->description;
    else if (word(parser, "author")) { target = &rule->author; present = &rule->has_author; }
    else if (word(parser, "created")) { target = &rule->created; present = &rule->has_created; }
    else if (word(parser, "modified")) { target = &rule->modified; present = &rule->has_modified; }
    if (target) {
        if (target->data || (present && *present)) { report(parser, parser->token.location, "duplicate metadata"); return false; }
        next_token(parser); if (!decode_string(parser, target) || !expect(parser, TOK_SEMICOLON, "';'")) return false;
        if (present)
            *present = true;
        return true;
    }
    if (take_word(parser, "severity")) {
        static const char *const names[] = {"info", "low", "medium", "high", "critical"}; int value;
        if (rule->has_severity) { report(parser, parser->token.location, "duplicate severity"); return false; }
        if (!enum_value(parser, names, 5, &value) || !expect(parser, TOK_SEMICOLON, "';'")) return false;
        rule->severity = (enum gg_severity)value; rule->has_severity = true; return true;
    }
    if (take_word(parser, "confidence")) {
        static const char *const names[] = {"low", "medium", "high"}; int value;
        if (rule->has_confidence) { report(parser, parser->token.location, "duplicate confidence"); return false; }
        if (!enum_value(parser, names, 3, &value) || !expect(parser, TOK_SEMICOLON, "';'")) return false;
        rule->confidence = (enum gg_confidence)value; rule->has_confidence = true; return true;
    }
    if (take_word(parser, "tags")) {
        if (rule->tags || !expect(parser, TOK_LBRACKET, "'['")) return false;
        while (!parser->failed && parser->token.kind != TOK_RBRACKET) {
            struct gg_text *tags;
            if (rule->tag_count >= GG_MAX_TAGS) { report(parser, parser->token.location, "too many tags"); return false; }
            tags = realloc(rule->tags, (rule->tag_count + 1) * sizeof(*tags));
            if (!tags) { report(parser, parser->token.location, "out of memory"); return false; }
            rule->tags = tags; memset(&tags[rule->tag_count], 0, sizeof(*tags));
            if (!decode_string(parser, &tags[rule->tag_count++])) return false;
            if (!take(parser, TOK_COMMA)) break;
        }
        return expect(parser, TOK_RBRACKET, "']'") && expect(parser, TOK_SEMICOLON, "';'");
    }
    return false;
}

static bool parse_rule(struct parser *parser, struct gg_rule_syntax *rule)
{
    bool has_body = false;
    rule->location = parser->token.location;
    if (parser->token.kind != TOK_IDENTIFIER) {
        report(parser, parser->token.location, "expected rule identifier");
        return false;
    }
    if (!copy_token(parser, &rule->identifier, GG_MAX_IDENTIFIER_BYTES))
        return false;
    next_token(parser);
    if (!expect(parser, TOK_LBRACE, "'{'") ) return false;
    while (!parser->failed && parser->token.kind != TOK_RBRACE) {
        if (take_word(parser, "match")) {
            if (has_body) { report(parser, parser->token.location, "rule has more than one body"); return false; }
            has_body = true; rule->is_sequence = false;
            if (!parse_match(parser, &rule->body.match)) return false;
        } else if (take_word(parser, "sequence")) {
            if (has_body) { report(parser, parser->token.location, "rule has more than one body"); return false; }
            has_body = true; rule->is_sequence = true;
            if (!parse_sequence(parser, &rule->body.sequence)) return false;
        } else if (!parse_metadata(parser, rule)) {
            report(parser, parser->token.location, "unknown rule statement"); return false;
        }
    }
    if (!expect(parser, TOK_RBRACE, "'}'")) return false;
    if (!has_body || !rule->has_author || !rule->has_created || !rule->has_modified ||
        !rule->has_severity || !rule->has_confidence) {
        report(parser, rule->location, "rule is missing required metadata or body"); return false;
    }
    return true;
}

static void free_text(struct gg_text *text) { free(text->data); *text = (struct gg_text){0}; }

static void free_expression(struct gg_expression *expression)
{
    size_t i;
    if (!expression) return;
    free_expression(expression->left); free_expression(expression->right);
    for (i = 0; i < expression->item_count; i++) free_expression(expression->items[i]);
    free(expression->items); free_text(&expression->text); free(expression);
}

static void free_rule(struct gg_rule_syntax *rule)
{
    size_t i;
    free_text(&rule->identifier); free_text(&rule->title); free_text(&rule->description);
    free_text(&rule->author); free_text(&rule->created); free_text(&rule->modified);
    for (i = 0; i < rule->tag_count; i++) free_text(&rule->tags[i]);
    free(rule->tags);
    if (rule->is_sequence) {
        for (i = 0; i < rule->body.sequence.step_count; i++) {
            free_text(&rule->body.sequence.steps[i].name);
            free_expression(rule->body.sequence.steps[i].match.condition);
        }
        free(rule->body.sequence.steps);
    } else free_expression(rule->body.match.condition);
}

void gg_syntax_pack_free(struct gg_syntax_pack *pack)
{
    size_t i;
    if (!pack) return;
    for (i = 0; i < pack->rule_count; i++) free_rule(&pack->rules[i]);
    free(pack->rules); free(pack);
}

int gg_rules_parse(const char *name, const uint8_t *data, size_t size,
                   struct gg_syntax_pack **out, struct gg_diagnostics *diagnostics)
{
    struct parser parser = {.name = name, .data = data, .size = size, .line = 1,
                            .column = 1, .diagnostics = diagnostics};
    struct gg_syntax_pack *pack;
    if (!out || !diagnostics || (!data && size)) return -1;
    *out = NULL; diagnostics->count = 0;
    pack = calloc(1, sizeof(*pack));
    if (!pack) return -1;
    next_token(&parser);
    if (!take_word(&parser, "version") || parser.token.kind != TOK_NUMBER ||
        parser.token.size != 1 || parser.token.start[0] != '1') {
        report(&parser, parser.token.location, "expected language version 1"); goto fail;
    }
    pack->version = 1; next_token(&parser);
    if (!expect(&parser, TOK_SEMICOLON, "';'")) goto fail;
    while (!parser.failed && parser.token.kind != TOK_EOF) {
        struct gg_rule_syntax *rules;
        if (!take_word(&parser, "rule")) { report(&parser, parser.token.location, "expected rule"); goto fail; }
        if (pack->rule_count >= GG_MAX_RULES) { report(&parser, parser.token.location, "too many rules"); goto fail; }
        rules = realloc(pack->rules, (pack->rule_count + 1) * sizeof(*rules));
        if (!rules) { report(&parser, parser.token.location, "out of memory"); goto fail; }
        pack->rules = rules;
        memset(&rules[pack->rule_count], 0, sizeof(*rules));
        pack->rule_count++;
        if (!parse_rule(&parser, &rules[pack->rule_count - 1])) goto fail;
    }
    if (!pack->rule_count) { report(&parser, parser.token.location, "rule pack is empty"); goto fail; }
    *out = pack; return 0;
fail:
    gg_syntax_pack_free(pack); return -1;
}
