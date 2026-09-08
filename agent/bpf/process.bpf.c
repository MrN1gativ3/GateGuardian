#include "vmlinux.h"
#include "../include/events.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} processEventsBuffer SEC(".maps");


SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx)
{
    struct process_event *event;

    event = bpf_ringbuf_reserve(&processEventsBuffer, sizeof(*event), 0);
    if (!event)
        return 0;

    event->timestamp = bpf_ktime_get_ns();

    /*
     * bpf_get_current_pid_tgid():
     *
     * upper 32 bits = TGID
     * lower 32 bits = PID
     */
    uint64_t pid_tgid = bpf_get_current_pid_tgid();

    event->pid  = (uint32_t)pid_tgid;
    event->tgid = (uint32_t)(pid_tgid >> 32);

    /*
     * Current user and group IDs.
     */
    uint64_t uid_gid = bpf_get_current_uid_gid();

    event->uid = (uint32_t)uid_gid;
    event->gid = (uint32_t)(uid_gid >> 32);

    /*
     * Current process name.
     */
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    /*
     * execve() first argument:
     *
     * ctx->args[0] = filename
     */
    const char *filename = (const char *)ctx->args[0];

    bpf_probe_read_user_str(
        event->filename,
        sizeof(event->filename),
        filename
    );

    event->type = PROCESS_EXEC;

    bpf_ringbuf_submit(event, 0);

    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int trace_process_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    struct process_event *event;

    event = bpf_ringbuf_reserve(
        &processEventsBuffer,
        sizeof(*event),
        0
    );

    if (!event)
        return 0;

    event->timestamp = bpf_ktime_get_ns();

    /*
     * sched_process_fork provides the parent
     * and child PID.
     */
    event->pid  = ctx->child_pid;
    event->ppid = ctx->parent_pid;

    event->tgid = 0;
    event->uid = 0;
    event->gid = 0;
    event->exit_code = 0;

    /*
     * We don't have command names from this
     * tracepoint structure yet.
     */
    event->comm[0] = '\0';
    event->parent_comm[0] = '\0';
    event->filename[0] = '\0';

    event->type = PROCESS_FORK;

    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";

