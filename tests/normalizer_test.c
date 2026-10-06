#include "../agent/loader/normalize.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    struct normalized_event out;
    struct file_event file = {
        .timestamp = 10, .process_start_ns = 5, .pid = 2, .tgid = 1,
        .uid = 1000, .gid = 1000, .type = FILE_OPEN,
    };
    assert(normalize_file_event(&file, &out) == 0);
    assert(out.source == EVENT_SOURCE_FILE && out.outcome == EVENT_OUTCOME_ATTEMPT);
    assert(out.timestamp == 10 && out.process_start_ns == 5 && out.tgid == 1);
    file.type = 99;
    assert(normalize_file_event(&file, &out) == -EINVAL);

    struct process_event process = {.type = PROCESS_FORK};
    assert(normalize_process_event(&process, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_OBSERVED);
    process.type = PROCESS_EXEC;
    assert(normalize_process_event(&process, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_SUCCESS);
    process.type = PROCESS_EXEC_BLOCKED;
    process.policy_ret = -EPERM;
    assert(normalize_process_event(&process, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_BLOCKED && out.result == -EPERM);
    process.type = PROCESS_PTRACE;
    process.syscall_ret = -EPERM;
    assert(normalize_process_event(&process, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_FAILURE && out.result == -EPERM);

    struct process_memory_event memory = {.type = PROCESS_MPROTECT, .syscall_ret = 0};
    assert(normalize_memory_event(&memory, &out) == 0);
    assert(out.source == EVENT_SOURCE_PROCESS && out.outcome == EVENT_OUTCOME_SUCCESS);
    memory.syscall_ret = -ENOMEM;
    assert(normalize_memory_event(&memory, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_FAILURE);

    struct network_event network = {.type = NETWORK_CONNECT, .syscall_ret = -EINPROGRESS};
    assert(normalize_network_event(&network, &out) == 0);
    assert(out.source == EVENT_SOURCE_NETWORK && out.outcome == EVENT_OUTCOME_PENDING);
    network.syscall_ret = -ECONNREFUSED;
    assert(normalize_network_event(&network, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_FAILURE);
    network.type = NETWORK_ACCEPT;
    network.syscall_ret = 7;
    assert(normalize_network_event(&network, &out) == 0);
    assert(out.outcome == EVENT_OUTCOME_SUCCESS);
    assert(!strcmp(event_source_name(out.source), "network"));
    assert(!strcmp(event_outcome_name(out.outcome), "success"));
    return 0;
}
