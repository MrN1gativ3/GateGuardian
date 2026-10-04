#ifndef GATEGUARDIAN_NORMALIZE_H
#define GATEGUARDIAN_NORMALIZE_H

#include "../include/events.h"

#include <errno.h>
#include <stdint.h>

enum event_source {
    EVENT_SOURCE_FILE,
    EVENT_SOURCE_PROCESS,
    EVENT_SOURCE_NETWORK,
};

enum event_outcome {
    EVENT_OUTCOME_ATTEMPT,
    EVENT_OUTCOME_OBSERVED,
    EVENT_OUTCOME_SUCCESS,
    EVENT_OUTCOME_FAILURE,
    EVENT_OUTCOME_PENDING,
    EVENT_OUTCOME_BLOCKED,
};

/* Common fields only. Operation-specific evidence remains in its validated raw
 * record, so normalization does not discard detail or create a giant union. */
struct normalized_event {
    uint64_t timestamp;
    uint64_t process_start_ns;
    uint64_t operation_started_ns;
    int64_t result;
    uint32_t pid;
    uint32_t tgid;
    uint32_t uid;
    uint32_t gid;
    uint32_t capture_errors;
    uint32_t operation;
    enum event_source source;
    enum event_outcome outcome;
};

static inline const char *event_source_name(enum event_source source)
{
    static const char *names[] = {"file", "process", "network"};
    return (unsigned int)source < sizeof(names) / sizeof(names[0]) ? names[source] : "invalid";
}

static inline const char *event_outcome_name(enum event_outcome outcome)
{
    static const char *names[] = {
        "attempt", "observed", "success", "failure", "pending", "blocked",
    };
    return (unsigned int)outcome < sizeof(names) / sizeof(names[0]) ? names[outcome] : "invalid";
}

static inline void normalized_common(struct normalized_event *out, uint64_t timestamp,
                                     uint64_t process_start_ns, uint32_t pid, uint32_t tgid,
                                     uint32_t uid, uint32_t gid, uint32_t capture_errors,
                                     uint32_t operation, enum event_source source)
{
    *out = (struct normalized_event){
        .timestamp = timestamp,
        .process_start_ns = process_start_ns,
        .pid = pid,
        .tgid = tgid,
        .uid = uid,
        .gid = gid,
        .capture_errors = capture_errors,
        .operation = operation,
        .source = source,
    };
}

static inline int normalize_file_event(const struct file_event *event,
                                       struct normalized_event *out)
{
    if (!event || !out || event->type < FILE_OPEN || event->type > FILE_TRUNCATE)
        return -EINVAL;
    normalized_common(out, event->timestamp, event->process_start_ns, event->pid,
                      event->tgid, event->uid, event->gid, event->capture_errors,
                      event->type, EVENT_SOURCE_FILE);
    out->outcome = EVENT_OUTCOME_ATTEMPT;
    return 0;
}

static inline int normalize_process_event(const struct process_event *event,
                                          struct normalized_event *out)
{
    if (!event || !out || event->type > PROCESS_VM_WRITE)
        return -EINVAL;
    normalized_common(out, event->timestamp, event->process_start_ns, event->pid,
                      event->tgid, event->uid, event->gid, event->capture_errors,
                      event->type, EVENT_SOURCE_PROCESS);
    out->operation_started_ns = event->syscall_started_ns;
    out->result = event->type == PROCESS_EXEC_BLOCKED ? event->policy_ret : event->syscall_ret;
    if (event->type == PROCESS_EXEC)
        out->outcome = EVENT_OUTCOME_SUCCESS;
    else if (event->type == PROCESS_EXEC_BLOCKED)
        out->outcome = EVENT_OUTCOME_BLOCKED;
    else if (event->type == PROCESS_PTRACE || event->type == PROCESS_VM_WRITE)
        out->outcome = event->syscall_ret < 0 ? EVENT_OUTCOME_FAILURE : EVENT_OUTCOME_SUCCESS;
    else
        out->outcome = EVENT_OUTCOME_OBSERVED;
    return 0;
}

static inline int normalize_memory_event(const struct process_memory_event *event,
                                         struct normalized_event *out)
{
    if (!event || !out || event->type < PROCESS_MMAP || event->type > PROCESS_MUNMAP)
        return -EINVAL;
    normalized_common(out, event->timestamp, event->process_start_ns, event->pid,
                      event->tgid, event->uid, event->gid, event->capture_errors,
                      event->type, EVENT_SOURCE_PROCESS);
    out->operation_started_ns = event->syscall_started_ns;
    out->result = event->syscall_ret;
    out->outcome = event->syscall_ret < 0 ? EVENT_OUTCOME_FAILURE : EVENT_OUTCOME_SUCCESS;
    return 0;
}

static inline int normalize_network_event(const struct network_event *event,
                                          struct normalized_event *out)
{
    if (!event || !out || event->type < NETWORK_CONNECT || event->type > NETWORK_ACCEPT)
        return -EINVAL;
    normalized_common(out, event->timestamp, event->process_start_ns, event->pid,
                      event->tgid, event->uid, event->gid, event->capture_errors,
                      event->type, EVENT_SOURCE_NETWORK);
    out->operation_started_ns = event->syscall_started_ns;
    out->result = event->syscall_ret;
    if (event->type == NETWORK_CONNECT && event->syscall_ret == -EINPROGRESS)
        out->outcome = EVENT_OUTCOME_PENDING;
    else
        out->outcome = event->syscall_ret < 0 ? EVENT_OUTCOME_FAILURE : EVENT_OUTCOME_SUCCESS;
    return 0;
}

#endif
