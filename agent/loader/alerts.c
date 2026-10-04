#include "alerts.h"
#include "output.h"

#include <inttypes.h>
#include <stdio.h>

void emit_alerts(struct detection_result result, uint64_t timestamp,
                 uint32_t pid, uint32_t tgid, uint64_t process_start_ns,
                 const char *comm, const char *source)
{
    static const struct {
        uint32_t rule;
        const char *name;
        const char *severity;
        const char *action;
    } rules[] = {
        {DETECT_ANONYMOUS_EXEC, "ANONYMOUS_MEMORY_EXEC", "medium", "observe"},
        {DETECT_POLICY_BLOCK, "EXECUTION_POLICY_BLOCKED", "info", "blocked"},
        {DETECT_WX_MEMORY, "WRITABLE_EXECUTABLE_REQUEST", "medium", "observe"},
        {DETECT_WRITABLE_MMAP_EXEC, "WRITABLE_MMAP_THEN_EXEC", "medium", "observe"},
        {DETECT_PROCESS_WRITE, "PROCESS_ACCESS_WRITE", "medium", "observe"},
        {DETECT_MEMORY_EXEC_PROCESS_WRITE, "MEMORY_EXEC_THEN_PROCESS_WRITE", "high", "observe"},
        {DETECT_ANONYMOUS_EXEC_NETWORK, "ANONYMOUS_EXEC_THEN_NETWORK", "high", "observe"},
        {DETECT_EXEC_MEMORY_NETWORK, "EXECUTABLE_MEMORY_THEN_NETWORK", "high", "observe"},
    };

    for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        if (!(result.rules & rules[i].rule))
            continue;
        /* Timestamp + process birth + source identify the raw evidence record. */
        printf("ALERT RULE=[%s] SEVERITY=[%s] ACTION=[%s] MONOTONIC_NS=[%" PRIu64 "] "
               "PID=[%u] TGID=[%u] PROCESS_START_NS=[%" PRIu64 "] SOURCE=[%s]",
               rules[i].name, rules[i].severity, rules[i].action, timestamp,
               pid, tgid, process_start_ns, source);
        print_text_field("COMM", comm, 16);
        if (rules[i].rule == DETECT_WRITABLE_MMAP_EXEC)
            printf(" PRIOR_MAPPING_NS=[%" PRIu64 "] PRIOR_MAPPING_ADDR=[0x%" PRIx64 "]",
                   result.prior_mapping_ns, result.prior_mapping_address);
        if (rules[i].rule == DETECT_MEMORY_EXEC_PROCESS_WRITE ||
            rules[i].rule == DETECT_EXEC_MEMORY_NETWORK)
            printf(" PRIOR_MEMORY_NS=[%" PRIu64 "]", result.prior_memory_ns);
        if (rules[i].rule == DETECT_ANONYMOUS_EXEC_NETWORK)
            printf(" PRIOR_ANONYMOUS_EXEC_NS=[%" PRIu64 "]",
                   result.prior_anonymous_exec_ns);
        putchar('\n');
    }
}
