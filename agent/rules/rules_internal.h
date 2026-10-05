#ifndef GATEGUARDIAN_RULES_INTERNAL_H
#define GATEGUARDIAN_RULES_INTERNAL_H
#include "rules.h"
#include <stdbool.h>
#include <stdint.h>
#define GG_MAX_RULES 256u
#define GG_MAX_RULE_STEPS 8u
#define GG_MAX_EXPRESSION_NODES 64u
#define GG_MAX_EXPRESSION_DEPTH 16u
#define GG_MAX_IDENTIFIER_BYTES 64u
#define GG_MAX_STRING_BYTES 4096u
#define GG_MAX_LIST_ITEMS 64u
#define GG_MAX_TAGS 32u
enum gg_source_kind { GG_SOURCE_FILE, GG_SOURCE_PROCESS, GG_SOURCE_NETWORK };
enum gg_severity { GG_SEVERITY_INFO, GG_SEVERITY_LOW, GG_SEVERITY_MEDIUM, GG_SEVERITY_HIGH, GG_SEVERITY_CRITICAL };
enum gg_confidence { GG_CONFIDENCE_LOW, GG_CONFIDENCE_MEDIUM, GG_CONFIDENCE_HIGH };
enum gg_expression_kind { GG_EXPRESSION_LITERAL, GG_EXPRESSION_FIELD, GG_EXPRESSION_REFERENCE, GG_EXPRESSION_LIST, GG_EXPRESSION_UNARY, GG_EXPRESSION_BINARY, GG_EXPRESSION_EXISTS };
enum gg_literal_kind { GG_LITERAL_STRING, GG_LITERAL_INTEGER, GG_LITERAL_BOOLEAN, GG_LITERAL_IP, GG_LITERAL_CIDR, GG_LITERAL_DURATION };
enum gg_operator { GG_OPERATOR_NOT, GG_OPERATOR_AND, GG_OPERATOR_OR, GG_OPERATOR_EQUAL, GG_OPERATOR_NOT_EQUAL, GG_OPERATOR_LESS, GG_OPERATOR_LESS_EQUAL, GG_OPERATOR_GREATER, GG_OPERATOR_GREATER_EQUAL, GG_OPERATOR_IN, GG_OPERATOR_CONTAINS, GG_OPERATOR_STARTS_WITH, GG_OPERATOR_ENDS_WITH, GG_OPERATOR_MATCHES, GG_OPERATOR_UNDER, GG_OPERATOR_OVERLAPS };
struct gg_text { uint8_t *data; size_t size; };
struct gg_expression {
    enum gg_expression_kind kind; struct gg_source_location location;
    enum gg_operator operator; enum gg_literal_kind literal_kind;
    struct gg_text text; int64_t integer; bool boolean; uint64_t duration_ns;
    struct gg_expression *left; struct gg_expression *right;
    struct gg_expression **items; size_t item_count;
};
struct gg_match_syntax { enum gg_source_kind source; struct gg_expression *condition; struct gg_source_location location; };
struct gg_sequence_step_syntax { struct gg_text name; struct gg_match_syntax match; };
struct gg_sequence_syntax { uint64_t window_ns; struct gg_sequence_step_syntax *steps; size_t step_count; struct gg_source_location location; };
struct gg_rule_syntax {
    struct gg_text identifier, title, description, author, created, modified;
    struct gg_text *tags; size_t tag_count;
    enum gg_severity severity; enum gg_confidence confidence;
    bool has_author, has_created, has_modified, has_severity, has_confidence, is_sequence;
    union { struct gg_match_syntax match; struct gg_sequence_syntax sequence; } body;
    struct gg_source_location location;
};
struct gg_syntax_pack { uint32_t version; struct gg_rule_syntax *rules; size_t rule_count; };
#endif
