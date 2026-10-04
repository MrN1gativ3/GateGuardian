#ifndef GATEGUARDIAN_DETECTION_H
#define GATEGUARDIAN_DETECTION_H

#include "../include/events.h"

/* Small, explicit limits. Capacity losses are reported instead of hidden. */
#define DETECTION_PROCESS_CAPACITY 256
#define DETECTION_MAPPING_CAPACITY 16
#define DETECTION_RULE_COUNT 8
#define DETECTION_WINDOW_NS (5ULL * 1000000000)
#define DETECTION_NETWORK_WINDOW_NS (30ULL * 1000000000)
#define DETECTION_COOLDOWN_NS (30ULL * 1000000000)

enum detection_rule {
    DETECT_ANONYMOUS_EXEC = 1U << 0,
    DETECT_POLICY_BLOCK = 1U << 1,
    DETECT_WX_MEMORY = 1U << 2,
    DETECT_WRITABLE_MMAP_EXEC = 1U << 3,
    DETECT_PROCESS_WRITE = 1U << 4,
    DETECT_MEMORY_EXEC_PROCESS_WRITE = 1U << 5,
    DETECT_ANONYMOUS_EXEC_NETWORK = 1U << 6,
    DETECT_EXEC_MEMORY_NETWORK = 1U << 7,
};

struct detection_mapping {
    uint64_t timestamp;
    uint64_t address;
    uint64_t length;
};

struct detection_process {
    uint32_t tgid;
    uint64_t process_start_ns;
    uint64_t last_seen_ns;
    uint64_t last_exec_memory_ns;
    uint64_t last_anonymous_exec_ns;
    uint64_t last_alert_ns[DETECTION_RULE_COUNT];
    struct detection_mapping mappings[DETECTION_MAPPING_CAPACITY];
};

struct detector {
    struct detection_process processes[DETECTION_PROCESS_CAPACITY];
    uint64_t emitted;
    uint64_t suppressed;
    uint64_t state_evictions;
    uint64_t mapping_evictions;
    uint64_t skipped;
};

struct detection_result {
    uint32_t rules; /* Zero means no new alert. */
    uint64_t prior_mapping_ns;
    uint64_t prior_mapping_address;
    uint64_t prior_memory_ns;
    uint64_t prior_anonymous_exec_ns;
};

/* Pure rule evaluation: no allocation, output, kernel access, or enforcement.
 * Caller owns zero-initialized state and runs these from one collector thread. */
struct detection_result detect_process(struct detector *detector, const struct process_event *event);
struct detection_result detect_memory(struct detector *detector, const struct process_memory_event *event);
struct detection_result detect_network(struct detector *detector, const struct network_event *event);

#endif
