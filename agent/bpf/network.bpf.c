#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../include/events.h"

#define AF_INET_VALUE 2
#define AF_INET6_VALUE 10

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} networkEventsBuffer SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, NETWORK_STAT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} networkStats SEC(".maps");

struct network_pending {
    __u64 started_ns;
    __u64 user_address;
    __u64 user_length;
    __u32 type;
    __s32 socket_fd;
    __u32 address_length;
    __u32 address_family;
    __u32 scope_id;
    __u16 port;
    __u16 protocol;
    __u8 address[16];
    __u8 emit;
    __u8 capture_errors;
    __u8 socket_resolved;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct network_pending);
} pendingNetworkSyscalls SEC(".maps");

struct user_sockaddr_v4 {
    __u16 family;
    __u16 port;
    __u32 address;
    __u8 zero[8];
};

struct user_sockaddr_v6 {
    __u16 family;
    __u16 port;
    __u32 flow_info;
    __u8 address[16];
    __u32 scope_id;
};

static __always_inline void count_network_stat(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&networkStats, &key);
    if (value)
        (*value)++;
}

/* Return 1 for an IP address, 0 for a deliberately skipped family, and -1
 * when an IP address was supplied but could not be read safely. */
static __always_inline int capture_address(struct network_pending *pending,
                                           const void *address, __u32 length)
{
    __u16 family = 0;
    pending->address_length = length;
    if (!address || length < sizeof(family) ||
        bpf_probe_read_user(&family, sizeof(family), address))
        return -1;
    pending->address_family = family;
    if (family == AF_INET_VALUE) {
        struct user_sockaddr_v4 value = {};
        if (length < sizeof(value) || bpf_probe_read_user(&value, sizeof(value), address))
            return -1;
        pending->port = value.port;
        __builtin_memcpy(pending->address, &value.address, sizeof(value.address));
        return 1;
    }
    if (family == AF_INET6_VALUE) {
        struct user_sockaddr_v6 value = {};
        if (length < sizeof(value) || bpf_probe_read_user(&value, sizeof(value), address))
            return -1;
        pending->port = value.port;
        pending->scope_id = value.scope_id;
        __builtin_memcpy(pending->address, value.address, sizeof(value.address));
        return 1;
    }
    return 0;
}

static __always_inline int remember_network_syscall(struct trace_event_raw_sys_enter *ctx,
                                                    __u32 type)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct network_pending pending = {
        .started_ns = bpf_ktime_get_ns(),
        .type = type,
        .socket_fd = (__s32)ctx->args[0],
        .emit = 1,
    };
    if (type == NETWORK_ACCEPT) {
        pending.user_address = ctx->args[1];
        pending.user_length = ctx->args[2];
    } else {
        int captured = capture_address(&pending, (const void *)ctx->args[1],
                                       (__u32)ctx->args[2]);
        if (!captured) {
            pending.emit = 0;
            count_network_stat(NETWORK_STAT_UNSUPPORTED_FAMILY);
        } else if (captured < 0) {
            pending.capture_errors |= NETWORK_ADDRESS_ERROR;
        }
    }
    if (bpf_map_update_elem(&pendingNetworkSyscalls, &key, &pending, BPF_ANY))
        count_network_stat(NETWORK_STAT_TRACKING_FAILURE);
    return 0;
}

static __always_inline int read_process_start(__u64 *start)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct task_struct *leader = NULL;
    if (BPF_CORE_READ_INTO(&leader, task, group_leader) || !leader)
        return -1;
    return BPF_CORE_READ_INTO(start, leader, start_boottime);
}

static __always_inline int capture_socket_protocol(__u32 type,
                                                   struct socket *socket)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct network_pending *pending;
    struct sock *sk = NULL;
    __u16 protocol = 0, family = 0;

    pending = bpf_map_lookup_elem(&pendingNetworkSyscalls, &key);
    if (!pending || pending->type != type)
        return -1;
    if (!socket || BPF_CORE_READ_INTO(&sk, socket, sk) || !sk ||
        BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family) ||
        BPF_CORE_READ_INTO(&protocol, sk, sk_protocol)) {
        pending->capture_errors |= NETWORK_PROTOCOL_ERROR;
        return -1;
    }
    pending->socket_resolved = 1;
    if (type == NETWORK_ACCEPT && family != AF_INET_VALUE &&
        family != AF_INET6_VALUE && pending->emit) {
        pending->emit = 0;
        count_network_stat(NETWORK_STAT_UNSUPPORTED_FAMILY);
    }
    pending->protocol = protocol;
    pending->capture_errors &= ~NETWORK_PROTOCOL_ERROR;
    return 0;
}

/* Syscall tracepoints provide addresses and completed results. These LSM hooks
 * add the socket protocol while the kernel still has the resolved socket. */
SEC("lsm/socket_connect")
int BPF_PROG(network_socket_connect, struct socket *socket,
             struct sockaddr *address, int address_length, int ret)
{
    (void)address;
    (void)address_length;
    (void)capture_socket_protocol(NETWORK_CONNECT, socket);
    return ret;
}

SEC("lsm/socket_bind")
int BPF_PROG(network_socket_bind, struct socket *socket,
             struct sockaddr *address, int address_length, int ret)
{
    (void)address;
    (void)address_length;
    (void)capture_socket_protocol(NETWORK_BIND, socket);
    return ret;
}

SEC("lsm/socket_accept")
int BPF_PROG(network_socket_accept, struct socket *socket,
             struct socket *new_socket, int ret)
{
    /* At this hook the accepted socket may not have a protocol object yet. */
    (void)new_socket;
    (void)capture_socket_protocol(NETWORK_ACCEPT, socket);
    return ret;
}

static __always_inline int finish_network_syscall(struct trace_event_raw_sys_exit *ctx,
                                                  __u32 type)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct network_pending *pending = bpf_map_lookup_elem(&pendingNetworkSyscalls, &key);
    if (!pending || pending->type != type) {
        count_network_stat(NETWORK_STAT_UNMATCHED_EXIT);
        bpf_map_delete_elem(&pendingNetworkSyscalls, &key);
        return 0;
    }
    if (pending->emit && type == NETWORK_ACCEPT && ctx->ret >= 0) {
        __u32 length = 0;
        if (!pending->user_address) {
            pending->capture_errors |= NETWORK_ADDRESS_NOT_REQUESTED;
        } else if (!pending->user_length ||
                   bpf_probe_read_user(&length, sizeof(length), (const void *)pending->user_length)) {
            pending->capture_errors |= NETWORK_ADDRESS_ERROR;
        } else {
            int captured = capture_address(pending, (const void *)pending->user_address, length);
            if (!captured) {
                pending->emit = 0;
                count_network_stat(NETWORK_STAT_UNSUPPORTED_FAMILY);
            } else if (captured < 0) {
                pending->capture_errors |= NETWORK_ADDRESS_ERROR;
            }
        }
    }
    if (!pending->emit) {
        bpf_map_delete_elem(&pendingNetworkSyscalls, &key);
        return 0;
    }
    /* Early syscall failures may legitimately never reach the socket hook. */
    if (ctx->ret >= 0 && !pending->socket_resolved)
        pending->capture_errors |= NETWORK_PROTOCOL_ERROR;
    struct network_event *event = bpf_ringbuf_reserve(&networkEventsBuffer, sizeof(*event), 0);
    if (!event) {
        count_network_stat(NETWORK_STAT_BUFFER_FULL);
        bpf_map_delete_elem(&pendingNetworkSyscalls, &key);
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    __u64 ids = bpf_get_current_pid_tgid();
    event->pid = (__u32)ids;
    event->tgid = ids >> 32;
    ids = bpf_get_current_uid_gid();
    event->uid = (__u32)ids;
    event->gid = ids >> 32;
    event->timestamp = bpf_ktime_get_ns();
    event->process_start_ns = 0;
    event->syscall_started_ns = pending->started_ns;
    event->syscall_ret = ctx->ret;
    event->type = pending->type;
    event->capture_errors = pending->capture_errors;
    event->socket_fd = pending->socket_fd;
    event->address_length = pending->address_length;
    event->address_family = pending->address_family;
    event->scope_id = pending->scope_id;
    event->port = pending->port;
    event->protocol = pending->protocol;
    __builtin_memcpy(event->address, pending->address, sizeof(event->address));
    if (read_process_start(&event->process_start_ns) ||
        bpf_get_current_comm(event->comm, sizeof(event->comm)))
        event->capture_errors |= NETWORK_METADATA_ERROR;
    if (event->capture_errors & ~NETWORK_ADDRESS_NOT_REQUESTED)
        count_network_stat(NETWORK_STAT_CAPTURE_FAILURE);
    bpf_ringbuf_submit(event, 0);
    bpf_map_delete_elem(&pendingNetworkSyscalls, &key);
    return 0;
}

#define NETWORK_SYSCALL(name, event_type)                                      \
    SEC("tracepoint/syscalls/sys_enter_" #name)                               \
    int trace_##name##_enter(struct trace_event_raw_sys_enter *ctx)            \
    { return remember_network_syscall(ctx, event_type); }                      \
    SEC("tracepoint/syscalls/sys_exit_" #name)                                \
    int trace_##name##_exit(struct trace_event_raw_sys_exit *ctx)              \
    { return finish_network_syscall(ctx, event_type); }

NETWORK_SYSCALL(connect, NETWORK_CONNECT)
NETWORK_SYSCALL(bind, NETWORK_BIND)
NETWORK_SYSCALL(accept, NETWORK_ACCEPT)
NETWORK_SYSCALL(accept4, NETWORK_ACCEPT)

SEC("tracepoint/sched/sched_process_exit")
int trace_network_task_exit(void *ctx)
{
    (void)ctx;
    __u64 key = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&pendingNetworkSyscalls, &key);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
