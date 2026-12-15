#ifndef GATEGUARDIAN_RULE_EVENT_H
#define GATEGUARDIAN_RULE_EVENT_H

#include "../include/events.h"
#include "rules.h"
#include "rules_internal.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GG_EVENT_MAX_ARGUMENTS 64u
#define GG_MATCH_MAX_CONDITIONS 64u
#define GG_SUPPRESSION_CAPACITY 2048u
#define GG_SEQUENCE_CAPACITY 2048u
#define GG_SEQUENCE_PER_RULE_CAPACITY 128u
#define GG_SEQUENCE_SEARCH_LIMIT 4096u

struct gg_string_view {
    const uint8_t *data;
    size_t size;
};

struct gg_string_list_view {
    const struct gg_string_view *items;
    size_t count;
};

struct gg_object_key {
    uint64_t first;
    uint64_t second;
};

struct gg_memory_range {
    uint64_t start;
    uint64_t length;
};

struct gg_ip_value {
    uint8_t bytes[16];
    uint8_t family;
    uint8_t prefix;
};

struct gg_event_value {
    enum gg_value_type type;
    bool available;
    union {
        bool boolean;
        int64_t integer;
        struct gg_string_view string;
        struct gg_string_list_view strings;
        struct gg_object_key object;
        struct gg_memory_range range;
        struct gg_ip_value ip;
    };
};

struct gg_event_view {
    uint64_t timestamp;
    enum gg_source_kind source;
    struct gg_event_value values[GG_FIELD_COUNT];
};

struct gg_event_scratch {
    char primary_path[4353];
    char source_path[4353];
    char destination_path[4353];
    char command_line[PROCESS_ARGS_CAPACITY + GG_EVENT_MAX_ARGUMENTS];
    char process_user[32];
    char file_owner[32];
    char network_address[46];
    struct gg_string_view arguments[GG_EVENT_MAX_ARGUMENTS];
};

struct gg_process_context {
    struct gg_string_view name;
    struct gg_string_view path;
    struct gg_string_view command_line;
    struct gg_string_view parent_name;
    struct gg_string_view parent_path;
};

struct gg_rule_match {
    const uint8_t *identifier;
    size_t identifier_size;
    const uint8_t *metadata_id;
    size_t metadata_id_size;
    const uint8_t *author;
    size_t author_size;
    const uint8_t *mitre;
    size_t mitre_size;
    enum gg_severity severity;
    enum gg_confidence confidence;
    uint8_t actions;
    const struct gg_event_view *event;
    size_t condition_count;
    uint32_t condition_indexes[GG_MATCH_MAX_CONDITIONS];
    struct gg_source_location conditions[GG_MATCH_MAX_CONDITIONS];
    size_t sequence_step_count;
    uint64_t sequence_timestamps[GG_MAX_RULE_STEPS];
};

typedef void (*gg_match_fn)(const struct gg_rule_match *match, void *context);

struct gg_engine_totals {
    uint64_t emitted;
    uint64_t suppressed;
    uint64_t skipped;
    uint64_t unavailable;
    uint64_t evaluation_errors;
    uint64_t sequence_expired;
    uint64_t sequence_invalidated;
    uint64_t sequence_evicted;
    uint64_t sequence_search_limited;
};

struct gg_suppression_entry;
struct gg_sequence_candidate;
struct gg_engine {
    const struct gg_rule_image *image;
    struct gg_suppression_entry *suppression;
    size_t suppression_capacity;
    struct gg_sequence_candidate *sequence;
    size_t sequence_capacity;
    uint64_t sequence_watermark;
    uint64_t sequence_expiry_watermark;
    uint64_t sequence_observation_id;
    uint64_t sequence_evictions_by_stage[GG_MAX_RULES][GG_MAX_RULE_STEPS];
    struct gg_engine_totals totals;
};

int gg_event_from_file(const struct file_event *raw,
                       struct gg_event_view *view,
                       struct gg_event_scratch *scratch);
int gg_event_from_process(const struct process_event *raw,
                          struct gg_event_view *view,
                          struct gg_event_scratch *scratch);
int gg_event_from_memory(const struct process_memory_event *raw,
                         struct gg_event_view *view,
                         struct gg_event_scratch *scratch);
int gg_event_from_network(const struct network_event *raw,
                          struct gg_event_view *view,
                          struct gg_event_scratch *scratch);
bool gg_event_get(const struct gg_event_view *view, enum gg_field_id field,
                  struct gg_event_value *value);
void gg_event_apply_process_context(struct gg_event_view *view,
                                    const struct gg_process_context *context);

int gg_engine_init(struct gg_engine *engine, const struct gg_rule_image *image);
int gg_engine_observe(struct gg_engine *engine,
                      const struct gg_event_view *event,
                      gg_match_fn callback, void *context);
void gg_engine_destroy(struct gg_engine *engine);

#endif
