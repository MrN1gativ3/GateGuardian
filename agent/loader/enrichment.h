#ifndef GATEGUARDIAN_ENRICHMENT_H
#define GATEGUARDIAN_ENRICHMENT_H

#include "../include/events.h"
#include "../rules/rule_event.h"
#include "normalize.h"

#include <stdbool.h>

#define ENRICHMENT_PROCESS_CAPACITY 256
#define ENRICHMENT_EXECUTABLE_CAPACITY 512
#define ENRICHMENT_COMMAND_LINE_CAPACITY 1025

enum enrichment_source {
    ENRICHMENT_SOURCE_EVENT,
    ENRICHMENT_SOURCE_PROC,
};

struct process_identity {
    uint64_t process_start_ns;
    uint64_t parent_start_ns;
    uint64_t identity_since_ns;
    uint64_t last_seen_ns;
    uint64_t executable_inode;
    uint64_t executable_dev;
    uint32_t tgid;
    uint32_t parent_tgid;
    uint32_t exec_flags;
    uint32_t capture_errors;
    enum enrichment_source source;
    char comm[16];
    char executable[ENRICHMENT_EXECUTABLE_CAPACITY];
    char executable_name[256];
    char command_line[ENRICHMENT_COMMAND_LINE_CAPACITY];
};

struct enrichment_proc_retry {
    uint64_t process_start_ns;
    uint64_t retry_at_ns;
    uint32_t tgid;
};

struct enrichment_cache {
    struct enrichment_proc_retry proc_retry[1024];
    struct process_identity processes[ENRICHMENT_PROCESS_CAPACITY];
    uint64_t hits;
    uint64_t misses;
    uint64_t updates;
    uint64_t evictions;
    uint64_t stale_events;
    uint64_t truncations;
    uint64_t proc_attempts;
    uint64_t proc_loaded;
    uint64_t proc_rejected;
    uint32_t clock_ticks_per_second;
    bool proc_enabled;
};

/* One collector thread owns the table; TGID plus birth time prevents PID reuse
 * from attaching an old executable identity to a new process. */
void enrichment_observe_process(struct enrichment_cache *cache,
                                const struct process_event *event);
int enrichment_enable_proc(struct enrichment_cache *cache);
const struct process_identity *enrichment_lookup(struct enrichment_cache *cache,
                                                 const struct normalized_event *event);
const struct process_identity *print_enrichment(
    struct enrichment_cache *cache, const struct normalized_event *event);
void enrichment_rule_context(struct enrichment_cache *cache,
                             const struct process_identity *identity,
                             struct gg_process_context *context);

#endif
