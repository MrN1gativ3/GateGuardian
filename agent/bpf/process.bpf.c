#include "vmlinux.h"
#include "../include/events.h"
#include "../include/exec_policy.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "../include/ggr_exec_policy.h"

/* Kernel producers submit records here; the userspace loader consumes them. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} processEventsBuffer SEC(".maps");

/* Keep statistics per CPU so producers do not share one hot counter. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, PROCESS_STAT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} processStats SEC(".maps");

/* Small per-thread entry snapshots; never retain memory contents.
 * A normal hash reports insertion failure instead of silently evicting entries. */
struct pending_process_syscall {
    __u64 started_ns;
    __u64 request;
    __u64 local_iov_count;
    __u64 remote_iov_count;
    __u64 flags;
    __u32 type;
    __s32 target_pid_arg;
    __u64 address;
    __u64 length;
    __u64 requested_prot;
    __u64 mmap_flags;
    __u64 mmap_offset;
    __s32 mmap_fd;
    __s32 pkey;
    __u32 personality;
    __u32 capture_errors;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64); /* Packed host TGID/TID: concurrent threads stay separate. */
    __type(value, struct pending_process_syscall);
} pendingProcessSyscalls SEC(".maps");

/* Zero by default; the loader sets this before attaching an enabled policy. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} execPolicy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} ggrExecPolicyCount SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, GG_EXEC_POLICY_MAX_RULES);
    __type(key, __u32);
    __type(value, struct gg_exec_policy_rule);
} ggrExecPolicies SEC(".maps");

struct gg_exec_policy_scratch {
    char path[4096];
    /* Basename matching starts inside path; this tail keeps the maximum
     * pattern span inside the map value for verifier bounds analysis. */
    char path_tail[GG_EXEC_POLICY_PATTERN_SIZE];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct gg_exec_policy_scratch);
} ggrExecPolicyScratch SEC(".maps");

struct gg_exec_policy_name_scan {
    struct gg_exec_policy_scratch *scratch;
    __u32 path_size;
    __u32 name_offset;
};

static long scan_exec_name(__u32 index, void *opaque)
{
    struct gg_exec_policy_name_scan *scan = opaque;
    if (index >= scan->path_size || index >= sizeof(scan->scratch->path))
        return 1;
    if (scan->scratch->path[index] == '/')
        scan->name_offset = index + 1;
    return 0;
}

static __always_inline void count_stat(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&processStats, &key);
    if (value)
        (*value)++;
}

/* Threads share their leader's identity. Exec from a non-leader inherits that
 * birth time, so TGID + start time remains useful across thread and exec events. */
static __always_inline int read_process_start(struct task_struct *task, __u64 *start)
{
    struct task_struct *leader = NULL;
    if (BPF_CORE_READ_INTO(&leader, task, group_leader) || !leader)
        return -1;
    return BPF_CORE_READ_INTO(start, leader, start_boottime);
}

/* Reserve and initialize once; callers only fill operation-specific fields. */
static __always_inline struct process_event *reserve_event(__u32 type,
                                                             struct task_struct *task)
{
    struct process_event *event = bpf_ringbuf_reserve(&processEventsBuffer, sizeof(*event), 0);
    if (!event) {
        count_stat(PROCESS_STAT_BUFFER_FULL);
        return NULL;
    }
    _Static_assert(sizeof(*event) % sizeof(__u64) == 0, "event alignment");
    volatile __u64 *words = (volatile __u64 *)event;
    /* Volatile stores prevent clang from emitting unsupported large memset calls. */
    for (__u32 i = 0; i < sizeof(*event) / sizeof(*words); i++)
        words[i] = 0;

    event->timestamp = bpf_ktime_get_ns();
    event->type = type;

    struct task_struct *parent = NULL;
    const struct cred *cred = NULL;
    /* Read each field independently: one failure must not suppress other data.
     * Bitwise OR evaluates every read; all helpers return zero on success. */
    int errors = read_process_start(task, &event->process_start_ns);
    errors |= BPF_CORE_READ_INTO(&event->pid, task, pid);
    errors |= BPF_CORE_READ_INTO(&event->tgid, task, tgid);
    errors |= BPF_CORE_READ_INTO(&parent, task, real_parent);
    errors |= BPF_CORE_READ_INTO(&cred, task, cred);
    errors |= bpf_core_read(event->comm, sizeof(event->comm), &task->comm);

    if (parent) {
        errors |= BPF_CORE_READ_INTO(&event->ppid, parent, tgid);
        errors |= read_process_start(parent, &event->parent_start_ns);
        errors |= bpf_core_read(event->parent_comm, sizeof(event->parent_comm),
                                &parent->comm);
    } else {
        event->capture_errors |= PROCESS_METADATA_ERROR;
    }

    /* On fork, current is the creator. Credentials must come from the child. */
    if (cred) {
        errors |= BPF_CORE_READ_INTO(&event->uid, cred, uid.val);
        errors |= BPF_CORE_READ_INTO(&event->gid, cred, gid.val);
        errors |= BPF_CORE_READ_INTO(&event->euid, cred, euid.val);
        errors |= BPF_CORE_READ_INTO(&event->egid, cred, egid.val);
    } else {
        event->capture_errors |= PROCESS_METADATA_ERROR;
    }

    if (errors)
        event->capture_errors |= PROCESS_METADATA_ERROR;

    return event;
}

/* Count incomplete records, but keep them available to the collector. */
static __always_inline void submit_event(struct process_event *event)
{
    if (event->capture_errors)
        count_stat(PROCESS_STAT_CAPTURE_FAILURE);
    bpf_ringbuf_submit(event, 0);
}

static __always_inline void capture_file_identity(struct process_event *event,
                                                  struct file *file)
{
    struct inode *inode = NULL;
    struct super_block *super = NULL;
    struct dentry *dentry = NULL;
    const unsigned char *name = NULL;

    if (!file || BPF_CORE_READ_INTO(&inode, file, f_inode) || !inode ||
        BPF_CORE_READ_INTO(&super, inode, i_sb) || !super) {
        event->capture_errors |= PROCESS_EXECUTABLE_ERROR;
        return;
    }

    /* s_dev is a 32-bit dev_t. Reading it directly into the 64-bit event field
     * also copies the adjacent s_blocksize_bits byte on this kernel. */
    dev_t device = 0;
    int errors = BPF_CORE_READ_INTO(&event->executable_inode, inode, i_ino);
    errors |= BPF_CORE_READ_INTO(&device, super, s_dev);
    event->executable_dev = device;
    errors |= BPF_CORE_READ_INTO(&event->executable_fs_magic, super, s_magic);
    errors |= BPF_CORE_READ_INTO(&event->executable_nlink, inode, i_nlink);
    if (errors) {
        event->capture_errors |= PROCESS_EXECUTABLE_ERROR;
    } else {
        if (event->executable_fs_magic == PROCESS_TMPFS_MAGIC ||
            event->executable_fs_magic == PROCESS_HUGETLBFS_MAGIC)
            event->exec_flags |= PROCESS_EXEC_MEMORY_FS;
        if (event->executable_nlink == 0)
            event->exec_flags |= PROCESS_EXEC_UNLINKED;
    }

    if (BPF_CORE_READ_INTO(&dentry, file, f_path.dentry) || !dentry ||
        BPF_CORE_READ_INTO(&name, dentry, d_name.name) || !name) {
        event->capture_errors |= PROCESS_EXECUTABLE_ERROR;
        return;
    }
    int bytes_read = bpf_probe_read_kernel_str(event->executable_name,
                                              sizeof(event->executable_name), name);
    if (bytes_read < 0 || bytes_read == sizeof(event->executable_name)) {
        if (bytes_read < 0)
            event->executable_name[0] = '\0';
        event->capture_errors |= PROCESS_EXECUTABLE_ERROR;
    }

    /* A name is only a hint. Use backing filesystem and link count as well. */
    if (event->executable_name[0] == 'm' && event->executable_name[1] == 'e' &&
        event->executable_name[2] == 'm' && event->executable_name[3] == 'f' &&
        event->executable_name[4] == 'd' && event->executable_name[5] == ':')
        event->exec_flags |= PROCESS_EXEC_MEMFD_NAME;
}

static __always_inline void capture_executable(struct process_event *event,
                                               struct mm_struct *mm)
{
    struct file *file = NULL;

    /* mm->exe_file identifies the final loaded binary, even for scripts/fd exec. */
    if (!mm || BPF_CORE_READ_INTO(&file, mm, exe_file))
        event->capture_errors |= PROCESS_EXECUTABLE_ERROR;
    capture_file_identity(event, file);
}

/* Both completed and denied exec records retain the kernel invocation name. */
static __always_inline void capture_filename(struct process_event *event,
                                             struct linux_binprm *bprm)
{
    const char *filename = BPF_CORE_READ(bprm, filename);
    int bytes_read = bpf_probe_read_kernel_str(event->filename, sizeof(event->filename), filename);

    if (bytes_read < 0 || bytes_read == sizeof(event->filename)) {
        if (bytes_read < 0)
            event->filename[0] = '\0';
        event->capture_errors |= PROCESS_FILENAME_ERROR;
    }
}

static __always_inline void capture_arguments(struct process_event *event,
                                              struct mm_struct *mm,
                                              struct linux_binprm *bprm)
{
    unsigned long start = 0, end = 0;
    int argc = 0;

    /* Exec has installed its new mm by this tracepoint. Read the new argument
     * area directly, avoiding an entry/exit map that can retain failed execs. */
    if (!mm || BPF_CORE_READ_INTO(&argc, bprm, argc) || argc < 0 ||
        BPF_CORE_READ_INTO(&start, mm, arg_start) ||
        BPF_CORE_READ_INTO(&end, mm, arg_end) || end < start) {
        event->capture_errors |= PROCESS_ARGUMENT_ERROR;
        return;
    }
    event->argc = (__u32)argc;
    unsigned long bytes = end - start;
    if (bytes > sizeof(event->args)) {
        bytes = sizeof(event->args);
        event->exec_flags |= PROCESS_EXEC_ARGS_TRUNCATED;
    }
    if (!bytes) {
        if (argc)
            event->capture_errors |= PROCESS_ARGUMENT_ERROR;
        return;
    }
    if (bpf_probe_read_user(event->args, (__u32)bytes, (const void *)start) < 0) {
        /* A failed read can partially modify the buffer. args_size stays zero. */
        event->capture_errors |= PROCESS_ARGUMENT_ERROR;
        return;
    }
    event->args_size = (__u32)bytes;
}

/* Raw tracepoints provide task pointers and avoid tracepoint record layout drift. */
SEC("raw_tp/sched_process_fork")
int trace_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    /* sched_process_fork arguments: creator task, then newly created task. */
    struct task_struct *parent = (void *)ctx->args[0];
    struct task_struct *child = (void *)ctx->args[1];
    struct process_event *event = reserve_event(PROCESS_FORK, child);
    if (!event)
        return 0;
    int errors = BPF_CORE_READ_INTO(&event->creator_pid, parent, pid);
    errors |= BPF_CORE_READ_INTO(&event->creator_tgid, parent, tgid);
    if (errors)
        event->capture_errors |= PROCESS_METADATA_ERROR;
    submit_event(event);
    return 0;
}

/* Emitted only after successful exec, for both execve and execveat. */
SEC("raw_tp/sched_process_exec")
int trace_process_exec(struct bpf_raw_tracepoint_args *ctx)
{
    /* sched_process_exec arguments: task, previous thread ID, execution context. */
    struct task_struct *task = (void *)ctx->args[0];
    struct linux_binprm *bprm = (void *)ctx->args[2];
    struct process_event *event = reserve_event(PROCESS_EXEC, task);
    if (!event)
        return 0;
    /* Exec from a non-leader thread can change its thread ID to the TGID. */
    event->old_pid = (__u32)ctx->args[1];
    struct mm_struct *mm = NULL;
    if (BPF_CORE_READ_INTO(&mm, task, mm))
        event->capture_errors |= PROCESS_EXECUTABLE_ERROR | PROCESS_ARGUMENT_ERROR;
    /* bpf_d_path is only exposed to tracing/LSM programs; calling it from
     * raw_tp is rejected by the verifier on every kernel, which prevented the
     * whole process sensor from loading. Use the kernel invocation name
     * instead, which is the field process.path rules match against. */
    capture_filename(event, bprm);
    capture_executable(event, mm);
    capture_arguments(event, mm, bprm);

    submit_event(event);
    return 0;
}

/* Task exits include individual threads; PID != TGID identifies a thread. */
SEC("raw_tp/sched_process_exit")
int trace_process_exit(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (void *)ctx->args[0];
    /* Fatal signals can end a task before its syscall exit hook runs. */
    __u64 key = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&pendingProcessSyscalls, &key);
    struct process_event *event = reserve_event(PROCESS_EXIT, task);
    if (!event)
        return 0;
    if (BPF_CORE_READ_INTO(&event->exit_code, task, exit_code))
        event->capture_errors |= PROCESS_METADATA_ERROR;
    submit_event(event);
    return 0;
}

static __always_inline int remember_process_syscall(struct trace_event_raw_sys_enter *ctx,
                                                    __u32 type)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct pending_process_syscall pending = {
        .started_ns = bpf_ktime_get_ns(),
        .type = type,
    };

    if (type == PROCESS_PTRACE) {
        pending.request = ctx->args[0];
        /* TRACEME asks the parent to trace the caller; its pid argument is ignored. */
        pending.target_pid_arg = pending.request == 0 ? 0 : (__s32)ctx->args[1];
    } else if (type == PROCESS_VM_WRITE) {
        pending.target_pid_arg = (__s32)ctx->args[0];
        pending.local_iov_count = ctx->args[2];
        pending.remote_iov_count = ctx->args[4];
        pending.flags = ctx->args[5];
    } else {
        pending.address = ctx->args[0];
        pending.length = ctx->args[1];
        if (type != PROCESS_MUNMAP)
            pending.requested_prot = ctx->args[2];
        if (type == PROCESS_MMAP) {
            pending.mmap_flags = ctx->args[3];
            pending.mmap_fd = (__s32)ctx->args[4];
            pending.mmap_offset = ctx->args[5];
        } else if (type == PROCESS_PKEY_MPROTECT) {
            pending.pkey = (__s32)ctx->args[3];
        }
        struct task_struct *task = (void *)bpf_get_current_task_btf();
        if (BPF_CORE_READ_INTO(&pending.personality, task, personality))
            pending.capture_errors |= PROCESS_METADATA_ERROR;
    }
    if (bpf_map_update_elem(&pendingProcessSyscalls, &key, &pending, BPF_ANY))
        count_stat(PROCESS_STAT_SYSCALL_TRACKING_FAILURE);
    return 0;
}

/* Memory records deliberately omit exec-only fields and remote memory payloads. */
static __always_inline void submit_memory_syscall(struct trace_event_raw_sys_exit *ctx,
                                                  const struct pending_process_syscall *pending)
{
    struct process_memory_event *event = bpf_ringbuf_reserve(&processEventsBuffer,
                                                            sizeof(*event), 0);
    if (!event) {
        count_stat(PROCESS_STAT_BUFFER_FULL);
        return;
    }
    __builtin_memset(event, 0, sizeof(*event));
    __u64 ids = bpf_get_current_pid_tgid();
    event->pid = (__u32)ids;
    event->tgid = ids >> 32;
    ids = bpf_get_current_uid_gid();
    event->uid = (__u32)ids;
    event->gid = ids >> 32;
    event->timestamp = bpf_ktime_get_ns();
    event->syscall_started_ns = pending->started_ns;
    event->syscall_ret = ctx->ret;
    event->type = pending->type;
    event->address = pending->address;
    event->length = pending->length;
    event->requested_prot = pending->requested_prot;
    event->mmap_flags = pending->mmap_flags;
    event->mmap_fd = pending->mmap_fd;
    event->mmap_offset = pending->mmap_offset;
    event->pkey = pending->pkey;
    event->personality = pending->personality;
    event->capture_errors = pending->capture_errors;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    if (read_process_start(task, &event->process_start_ns))
        event->capture_errors |= PROCESS_METADATA_ERROR;
    if (bpf_get_current_comm(event->comm, sizeof(event->comm)))
        event->capture_errors |= PROCESS_METADATA_ERROR;
    if (event->capture_errors)
        count_stat(PROCESS_STAT_CAPTURE_FAILURE);
    bpf_ringbuf_submit(event, 0);
}

static __always_inline int finish_process_syscall(struct trace_event_raw_sys_exit *ctx,
                                                  __u32 type)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct pending_process_syscall *pending = bpf_map_lookup_elem(&pendingProcessSyscalls, &key);
    if (!pending || pending->type != type) {
        /* Can occur when monitoring begins mid-syscall or entry tracking failed. */
        count_stat(PROCESS_STAT_SYSCALL_UNMATCHED_EXIT);
        bpf_map_delete_elem(&pendingProcessSyscalls, &key);
        return 0;
    }

    if (type == PROCESS_MMAP || type == PROCESS_MPROTECT ||
        type == PROCESS_PKEY_MPROTECT || type == PROCESS_MUNMAP) {
        submit_memory_syscall(ctx, pending);
        bpf_map_delete_elem(&pendingProcessSyscalls, &key);
        return 0;
    }

    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct process_event *event = reserve_event(type, task);
    if (event) {
        event->syscall_started_ns = pending->started_ns;
        event->syscall_ret = ctx->ret;
        event->target_pid_arg = pending->target_pid_arg;
        event->target_pid_valid = type != PROCESS_PTRACE || pending->request != 0;
        event->ptrace_request = pending->request;
        event->local_iov_count = pending->local_iov_count;
        event->remote_iov_count = pending->remote_iov_count;
        event->syscall_flags = pending->flags;
        submit_event(event);
    }
    /* Always remove entries, including when the event ring buffer is full. */
    bpf_map_delete_elem(&pendingProcessSyscalls, &key);
    return 0;
}

/* Named syscall tracepoints avoid hard-coded architecture syscall numbers.
 * These records describe completed calls, not confirmed malicious injection. */
SEC("tracepoint/syscalls/sys_enter_ptrace")
int trace_ptrace_enter(struct trace_event_raw_sys_enter *ctx)
{
    return remember_process_syscall(ctx, PROCESS_PTRACE);
}

SEC("tracepoint/syscalls/sys_exit_ptrace")
int trace_ptrace_exit(struct trace_event_raw_sys_exit *ctx)
{
    return finish_process_syscall(ctx, PROCESS_PTRACE);
}

SEC("tracepoint/syscalls/sys_enter_process_vm_writev")
int trace_process_vm_write_enter(struct trace_event_raw_sys_enter *ctx)
{
    return remember_process_syscall(ctx, PROCESS_VM_WRITE);
}

SEC("tracepoint/syscalls/sys_exit_process_vm_writev")
int trace_process_vm_write_exit(struct trace_event_raw_sys_exit *ctx)
{
    return finish_process_syscall(ctx, PROCESS_VM_WRITE);
}

/* Mapping and protection changes retain their raw requests and outcomes.
 * Collect non-executable requests too, so later correlation can establish
 * writable mappings before a request for executable permissions. */
SEC("tracepoint/syscalls/sys_enter_mmap")
int trace_mmap_enter(struct trace_event_raw_sys_enter *ctx)
{
    return remember_process_syscall(ctx, PROCESS_MMAP);
}

SEC("tracepoint/syscalls/sys_exit_mmap")
int trace_mmap_exit(struct trace_event_raw_sys_exit *ctx)
{
    return finish_process_syscall(ctx, PROCESS_MMAP);
}

SEC("tracepoint/syscalls/sys_enter_mprotect")
int trace_mprotect_enter(struct trace_event_raw_sys_enter *ctx)
{
    return remember_process_syscall(ctx, PROCESS_MPROTECT);
}

SEC("tracepoint/syscalls/sys_exit_mprotect")
int trace_mprotect_exit(struct trace_event_raw_sys_exit *ctx)
{
    return finish_process_syscall(ctx, PROCESS_MPROTECT);
}

SEC("tracepoint/syscalls/sys_enter_pkey_mprotect")
int trace_pkey_mprotect_enter(struct trace_event_raw_sys_enter *ctx)
{
    return remember_process_syscall(ctx, PROCESS_PKEY_MPROTECT);
}

SEC("tracepoint/syscalls/sys_exit_pkey_mprotect")
int trace_pkey_mprotect_exit(struct trace_event_raw_sys_exit *ctx)
{
    return finish_process_syscall(ctx, PROCESS_PKEY_MPROTECT);
}

/* Released ranges invalidate userspace correlation evidence. */
SEC("tracepoint/syscalls/sys_enter_munmap")
int trace_munmap_enter(struct trace_event_raw_sys_enter *ctx)
{
    return remember_process_syscall(ctx, PROCESS_MUNMAP);
}

SEC("tracepoint/syscalls/sys_exit_munmap")
int trace_munmap_exit(struct trace_event_raw_sys_exit *ctx)
{
    return finish_process_syscall(ctx, PROCESS_MUNMAP);
}

/* This pre-exec hook checks each binary/interpreter before execution is allowed.
 * Reporting is best effort; a full ring buffer must never disable enforcement.
 * The loader does not load/attach this program in monitoring-only mode. */
SEC("lsm/bprm_check_security")
int BPF_PROG(enforce_exec_policy, struct linux_binprm *bprm, int ret)
{
    if (ret)
        return ret;

    __u32 key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&execPolicy, &key);
    __u32 *policy_count = bpf_map_lookup_elem(&ggrExecPolicyCount, &key);
    if ((!enabled || !*enabled) && (!policy_count || !*policy_count))
        return ret;

    int decision = 0;
    /* Keep the LSM hook's trusted pointer provenance for bpf_d_path. */
    struct file *file = bprm->file;
    long resolved_bytes = -1;
    int file_error = file ? 0 : 1;
    if (policy_count && *policy_count) {
        struct gg_exec_policy_scratch *scratch =
            bpf_map_lookup_elem(&ggrExecPolicyScratch, &key);
        if (scratch && !file_error && file)
            resolved_bytes = bpf_d_path((struct path *)&file->f_path, scratch->path,
                                        sizeof(scratch->path));
        if (resolved_bytes <= 0 ||
            resolved_bytes >= (long)sizeof(scratch->path)) {
            count_stat(PROCESS_STAT_POLICY_READ_FAILURE);
        }
        {
            int have_path = resolved_bytes > 0 &&
                            resolved_bytes < (long)sizeof(scratch->path);
            __u32 path_size = have_path ? (__u32)resolved_bytes - 1 : 0;
            __u32 name_offset = 0;
            __u32 limit = *policy_count;
            if (limit > GG_EXEC_POLICY_MAX_RULES)
                limit = GG_EXEC_POLICY_MAX_RULES;
            if (have_path) {
                struct gg_exec_policy_name_scan scan = {
                    .scratch = scratch,
                    .path_size = path_size,
                };
                if (bpf_loop(path_size, scan_exec_name, &scan, 0) < 0) {
                    have_path = 0;
                    count_stat(PROCESS_STAT_POLICY_READ_FAILURE);
                } else {
                    name_offset = scan.name_offset;
                    if (name_offset > path_size ||
                        name_offset >= sizeof(scratch->path)) {
                        have_path = 0;
                        count_stat(PROCESS_STAT_POLICY_READ_FAILURE);
                    }
                }
            }
            for (__u32 i = 0; i < GG_EXEC_POLICY_MAX_RULES; i++) {
                if (i >= limit)
                    break;
                struct gg_exec_policy_rule *rule =
                    bpf_map_lookup_elem(&ggrExecPolicies, &i);
                __u32 uid = (__u32)bpf_get_current_uid_gid();
                if (rule && ((have_path && gg_exec_policy_rule_matches(
                                 rule, scratch->path + name_offset,
                                 path_size - name_offset, scratch->path,
                                 path_size, uid)) ||
                             (!have_path &&
                              gg_exec_policy_rule_may_match_without_path(rule, uid)))) {
                    decision = -PROCESS_POLICY_EPERM;
                    break;
                }
            }
        }
    }

    struct inode *inode = NULL;
    struct super_block *super = NULL;
    __u64 magic = 0;
    __u32 nlink = 0;
    int errors = 0;
    if (!decision && enabled && *enabled) {
        errors = file_error;
        if (!errors && file)
            errors = BPF_CORE_READ_INTO(&inode, file, f_inode);
        if (!errors && inode)
            errors = BPF_CORE_READ_INTO(&super, inode, i_sb);
        if (!file || !inode || !super)
            errors = 1;
        if (!errors) {
            errors = BPF_CORE_READ_INTO(&magic, super, s_magic);
            errors |= BPF_CORE_READ_INTO(&nlink, inode, i_nlink);
        }
        if (errors)
            count_stat(PROCESS_STAT_POLICY_READ_FAILURE);
        decision = process_exec_decision(*enabled, magic, nlink, ret, errors);
    }
    if (!decision)
        return ret;

    count_stat(PROCESS_STAT_POLICY_BLOCKED);
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct process_event *event = reserve_event(PROCESS_EXEC_BLOCKED, task);
    if (event) {
        event->policy_ret = decision;
        if (resolved_bytes > 0 &&
            resolved_bytes < (long)sizeof(event->filename)) {
            long copied = bpf_d_path((struct path *)&file->f_path, event->filename,
                                     sizeof(event->filename));
            if (copied <= 0 || copied >= (long)sizeof(event->filename))
                event->capture_errors |= PROCESS_FILENAME_ERROR;
        } else {
            capture_filename(event, bprm);
        }
        capture_file_identity(event, file);
        /* The target image is not installed: do not read the caller's argv as
         * if it belonged to the denied executable. Credentials are caller's. */
        submit_event(event);
    }
    return decision;
}

char LICENSE[] SEC("license") = "GPL";
