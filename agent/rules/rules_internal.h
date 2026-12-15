#ifndef GATEGUARDIAN_RULES_INTERNAL_H
#define GATEGUARDIAN_RULES_INTERNAL_H
#include "rules.h"
#include "../include/ggr_exec_policy.h"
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
#define GG_ACTION_ALERT 1u
#define GG_ACTION_BLOCK 2u
#define GG_INTERNAL_CORRELATION_WINDOW_NS (10ULL * 60ULL * 1000000000ULL)
#define GG_RULE_IMAGE_MAGIC 0x47524731u
/* Compiled rule images live only in a sealed memfd for the life of one
 * collector process; signed packs carry GGR source and are recompiled at
 * load. This version therefore guards a compile/runtime pair inside a single
 * build, not any on-disk format, so bumping it does not invalidate .ggp
 * packs. It must still match, or the engine refuses the image. */
#define GG_RULE_IMAGE_VERSION 2u
enum gg_source_kind {
    GG_SOURCE_FILE,
    GG_SOURCE_PROCESS,
    GG_SOURCE_NETWORK,
};
enum gg_severity {
    GG_SEVERITY_INFO,
    GG_SEVERITY_LOW,
    GG_SEVERITY_MEDIUM,
    GG_SEVERITY_HIGH,
    GG_SEVERITY_CRITICAL,
};
enum gg_confidence {
    GG_CONFIDENCE_LOW,
    GG_CONFIDENCE_MEDIUM,
    GG_CONFIDENCE_HIGH,
};
enum gg_expression_kind {
    GG_EXPRESSION_LITERAL,
    GG_EXPRESSION_FIELD,
    GG_EXPRESSION_REFERENCE,
    GG_EXPRESSION_LIST,
    GG_EXPRESSION_UNARY,
    GG_EXPRESSION_BINARY,
    GG_EXPRESSION_EXISTS,
};
enum gg_literal_kind {
    GG_LITERAL_STRING,
    GG_LITERAL_INTEGER,
    GG_LITERAL_BOOLEAN,
    GG_LITERAL_IP,
    GG_LITERAL_CIDR,
    GG_LITERAL_DURATION,
};
enum gg_operator {
    GG_OPERATOR_NOT,
    GG_OPERATOR_EXCLUDE_NOT,
    GG_OPERATOR_AND,
    GG_OPERATOR_OR,
    GG_OPERATOR_EQUAL,
    GG_OPERATOR_NOT_EQUAL,
    GG_OPERATOR_LESS,
    GG_OPERATOR_LESS_EQUAL,
    GG_OPERATOR_GREATER,
    GG_OPERATOR_GREATER_EQUAL,
    GG_OPERATOR_IN,
    GG_OPERATOR_CONTAINS,
    GG_OPERATOR_STARTS_WITH,
    GG_OPERATOR_ENDS_WITH,
    GG_OPERATOR_MATCHES,
    GG_OPERATOR_UNDER,
    GG_OPERATOR_WITHIN,
    GG_OPERATOR_OVERLAPS,
};
struct gg_text {
    uint8_t *data;
    size_t size;
};
struct gg_expression {
    enum gg_expression_kind kind;
    struct gg_source_location location;
    enum gg_operator operator;
    enum gg_literal_kind literal_kind;
    struct gg_text text;
    int64_t integer;
    bool boolean;
    uint64_t duration_ns;
    struct gg_expression *left;
    struct gg_expression *right;
    struct gg_expression **items;
    size_t item_count;
};
enum gg_syntax_value_kind {
    GG_SYNTAX_STRING,
    GG_SYNTAX_INTEGER,
    GG_SYNTAX_BOOLEAN,
};
struct gg_syntax_value {
    enum gg_syntax_value_kind kind;
    struct gg_text text;
    int64_t integer;
    bool boolean;
    struct gg_source_location location;
};
struct gg_predicate_syntax {
    struct gg_text field;
    struct gg_syntax_value *values;
    size_t value_count;
    bool require_all;
    struct gg_source_location location;
};
struct gg_match_syntax {
    enum gg_source_kind source;
    struct gg_predicate_syntax *predicates;
    size_t predicate_count;
    struct gg_source_location location;
};
struct gg_rule_syntax {
    struct gg_text identifier, metadata_id, author;
    struct gg_text *mitre;
    size_t mitre_count;
    enum gg_severity severity;
    enum gg_confidence confidence;
    struct gg_match_syntax match;
    struct gg_match_syntax *excludes;
    size_t exclude_count;
    struct gg_match_syntax *next;
    size_t next_count;
    uint8_t actions;
    struct gg_source_location location;
};
struct gg_syntax_pack {
    uint32_t version;
    struct gg_rule_syntax *rules;
    size_t rule_count;
};

enum gg_value_type {
    GG_VALUE_INVALID, GG_VALUE_BOOL, GG_VALUE_INTEGER, GG_VALUE_STRING,
    GG_VALUE_PATH, GG_VALUE_IP, GG_VALUE_CIDR, GG_VALUE_MEMORY_RANGE,
    GG_VALUE_PROCESS_OBJECT, GG_VALUE_FILE_OBJECT, GG_VALUE_LIST,
};
enum gg_field_id {
    GG_FIELD_EVENT_SOURCE, GG_FIELD_EVENT_OPERATION, GG_FIELD_EVENT_OUTCOME,
    GG_FIELD_EVENT_CAPTURE_COMPLETE, GG_FIELD_ACTOR, GG_FIELD_PROCESS_NAME,
    GG_FIELD_FILE, GG_FIELD_FILE_DIRECTORY, GG_FIELD_FILE_NAME,
    GG_FIELD_FILE_FULL_PATH, GG_FIELD_FILE_SOURCE_DIRECTORY,
    GG_FIELD_FILE_SOURCE_NAME, GG_FIELD_FILE_SOURCE_FULL_PATH,
    GG_FIELD_FILE_DESTINATION_DIRECTORY, GG_FIELD_FILE_DESTINATION_NAME,
    GG_FIELD_FILE_DESTINATION_FULL_PATH, GG_FIELD_FILE_LINK_TARGET,
    GG_FIELD_FILE_MODE, GG_FIELD_FILE_EXECUTABLE, GG_FIELD_FILE_ALLOWED,
    GG_FIELD_FILE_OWNER_UID, GG_FIELD_FILE_OWNER_GID,
    GG_FIELD_FILE_OPEN_FLAGS, GG_FIELD_FILE_RENAME_FLAGS, GG_FIELD_FILE_TYPE,
    GG_FIELD_EXECUTABLE, GG_FIELD_PROCESS_EXECUTABLE_NAME,
    GG_FIELD_PROCESS_EXECUTABLE_PATH, GG_FIELD_PROCESS_COMMAND_LINE,
    GG_FIELD_PROCESS_ARGUMENTS, GG_FIELD_PROCESS_ARGUMENTS_TRUNCATED,
    GG_FIELD_PROCESS_EXECUTABLE_MEMORY_BACKED,
    GG_FIELD_PROCESS_EXECUTABLE_UNLINKED, GG_FIELD_PROCESS_ACCESS_WRITE,
    GG_FIELD_PROCESS_UID, GG_FIELD_PROCESS_GID, GG_FIELD_PROCESS_EUID,
    GG_FIELD_PROCESS_EGID, GG_FIELD_PARENT, GG_FIELD_PARENT_NAME,
    GG_FIELD_PARENT_EXECUTABLE_NAME, GG_FIELD_PARENT_EXECUTABLE_PATH,
    GG_FIELD_TARGET, GG_FIELD_TARGET_NAME, GG_FIELD_TARGET_EXECUTABLE_NAME,
    GG_FIELD_TARGET_EXECUTABLE_PATH, GG_FIELD_MEMORY_ANONYMOUS,
    GG_FIELD_MEMORY_READ, GG_FIELD_MEMORY_WRITE, GG_FIELD_MEMORY_EXECUTE,
    GG_FIELD_MEMORY_REGION, GG_FIELD_NETWORK_FAMILY, GG_FIELD_NETWORK_ADDRESS,
    GG_FIELD_NETWORK_PORT, GG_FIELD_NETWORK_LOOPBACK, GG_FIELD_NETWORK_PRIVATE,
    GG_FIELD_FILE_OWNER_NAME,
    GG_FIELD_PROCESS_PATH,
    GG_FIELD_PROCESS_PARENT_NAME,
    GG_FIELD_PROCESS_PARENT_PATH,
    GG_FIELD_PROCESS_USER_NAME,
    GG_FIELD_NETWORK_PROTOCOL,
    GG_FIELD_NETWORK_SOURCE_IP,
    GG_FIELD_NETWORK_SOURCE_PORT,
    GG_FIELD_NETWORK_DESTINATION_IP,
    GG_FIELD_NETWORK_DESTINATION_PORT,
    GG_FIELD_COUNT,
};
#define GG_SOURCE_MASK_FILE (1u << GG_SOURCE_FILE)
#define GG_SOURCE_MASK_PROCESS (1u << GG_SOURCE_PROCESS)
#define GG_SOURCE_MASK_NETWORK (1u << GG_SOURCE_NETWORK)
#define GG_SOURCE_MASK_ALL \
    (GG_SOURCE_MASK_FILE | GG_SOURCE_MASK_PROCESS | GG_SOURCE_MASK_NETWORK)
#define GG_NODE_NONE UINT32_MAX
struct gg_field_schema {
    const char *name;
    enum gg_field_id id;
    enum gg_value_type type;
    enum gg_value_type element_type;
    uint32_t sources;
    uint64_t capabilities;
};
struct gg_compiled_expression {
    uint8_t kind, type, element_type, operator;
    uint32_t field_id, left, right, first_item, item_count;
    uint32_t reference_step, value_offset, value_size;
    int64_t integer;
    uint64_t duration_ns;
    uint8_t ip[16];
    uint8_t ip_family, ip_prefix;
    struct gg_source_location location;
};
struct gg_compiled_step {
    uint8_t source;
    uint32_t root_node;
    uint32_t name_offset, name_size;
    uint32_t operation_all_mask;
};
struct gg_compiled_rule {
    uint32_t mitre_offset, mitre_size;
    uint32_t identifier_offset, identifier_size, author_offset, author_size;
    uint32_t metadata_id_offset, metadata_id_size;
    uint32_t title_offset, title_size, description_offset, description_size;
    uint32_t first_step, step_count;
    uint64_t window_ns, capabilities;
    uint8_t severity, confidence, is_sequence, actions;
};
struct gg_rule_image {
    uint32_t magic, version, total_size, rule_count, step_count, node_count;
    uint32_t rules_offset, steps_offset, nodes_offset, strings_offset, strings_size;
    uint32_t warning_count;
    uint32_t exec_policy_offset, exec_policy_count;
    uint64_t capabilities;
};
const struct gg_field_schema *gg_schema_find(const uint8_t *name, size_t size);
bool gg_schema_supports_source(const struct gg_field_schema *field,
                               enum gg_source_kind source);
#endif
