#include "vmlinux.h"
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

enum event_type {
    EVENT_EXECVE,
    EVENT_OPENAT,
    EVENT_CONNET,
    EVENT_UNLINK,
};

struct event{
    u64 timestamp;
    u32 pid;
    u32 uid;
    u32 syscall;
    enum event_type type;
    char comm[16];
    char filename[256];
};

SEC("raw_tracepoint/sys_enter")
int trace_exec(struct bpf_raw_tracepoint_args *ctx)
{
    long id = ctx->args[1]; // syscall id
    if(id != 59 )
        return 0;
    
    bpf_printk("SYSCALL [execve] is called! [ID]: %ld\n", id);
    return 0;
}


char LICENSE[] SEC("license") = "GPL";
