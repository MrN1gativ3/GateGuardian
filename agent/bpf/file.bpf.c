#include "vmlinux.h"
#include "../include/events.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

extern int bpf_path_d_path(const struct path *path, char *buf,
                           size_t buf__sz) __weak __ksym;

#define MAY_WRITE 0x02
#define MAY_READ 0x04

/* Kernel producers submit records here; the userspace loader consumes them. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    /* Keep burst headroom without reserving the second path for single-path events. */
    __uint(max_entries, 32 * 1024 * 1024);
} fileEventsV2 SEC(".maps");

/* Keep statistics per CPU so producers do not share one hot counter. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, FILE_STAT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} fileStats SEC(".maps");

/* The collector must not generate telemetry from its own output writes. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} ignoredTgid SEC(".maps");

static __always_inline void count_stat(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&fileStats, &key);
    if (value)
        (*value)++;
}

static __always_inline int read_process_start(__u64 *start)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct task_struct *leader = NULL;
    if (BPF_CORE_READ_INTO(&leader, task, group_leader) || !leader)
        return -1;
    return BPF_CORE_READ_INTO(start, leader, start_boottime);
}

/* Reserve and initialize once; callers only fill operation-specific fields. */
static __always_inline struct file_event *reserve_event(__u32 type, int ret)
{
    __u64 ids = bpf_get_current_pid_tgid();
    __u32 key = 0;
    __u32 *ignored = bpf_map_lookup_elem(&ignoredTgid, &key);
    if (ignored && *ignored && *ignored == (__u32)(ids >> 32))
        return NULL;
    unsigned int size = gg_file_event_size(type);
    struct file_event *event = bpf_ringbuf_reserve(&fileEventsV2, size, 0);
    if (!event) {
        count_stat(FILE_STAT_BUFFER_FULL);
        return NULL;
    }
    /* Volatile stores prevent clang lowering this large clear to memset. */
    _Static_assert(sizeof(*event) % sizeof(__u64) == 0 &&
                   GG_FILE_EVENT_BASE_SIZE % sizeof(__u64) == 0, "event alignment");
    volatile __u64 *words = (volatile __u64 *)event;
    for (__u32 i = 0; i < size / sizeof(*words); i++)
        words[i] = 0;
    /* Helpers pack two 32-bit IDs: thread/user low, process/group high. */
    event->pid = (__u32)ids;
    event->tgid = ids >> 32;
    ids = bpf_get_current_uid_gid();
    event->uid = (__u32)ids;
    event->gid = ids >> 32;
    event->timestamp = bpf_ktime_get_ns();
    if (read_process_start(&event->process_start_ns) ||
        bpf_get_current_comm(event->comm, sizeof(event->comm)))
        event->capture_errors |= FILE_METADATA_ERROR;
    event->type = type;
    event->lsm_ret = ret;
    return event;
}

/* Retain the event on path failure; an empty field plus its error bit is explicit. */
static __always_inline void capture_path(struct file_event *event,
                                         const struct path *path, bool destination)
{
    char *buffer = destination ? event->new_path : event->path;
    long copied;

    /* Newer kernels restrict the legacy helper at hooks such as file_permission. */
    if (bpf_ksym_exists(bpf_path_d_path))
        copied = bpf_path_d_path(path, buffer, sizeof(event->path));
    else
        copied = bpf_d_path((struct path *)path, buffer, sizeof(event->path));
    if (copied < 0) {
        buffer[0] = '\0';
        event->capture_errors |= destination ? FILE_NEW_PATH_ERROR : FILE_PATH_ERROR;
    }
}

/* Copy a basename from kernel memory into the owned ring-buffer record. */
static __always_inline void capture_name(struct file_event *event,
                                         struct dentry *dentry, bool destination)
{
    char *buffer = destination ? event->new_file_name : event->file_name;
    const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
    int bytes_read = bpf_probe_read_kernel_str(buffer, sizeof(event->file_name), name);
    /* A full buffer can mean truncation; mark it conservatively. */
    if (bytes_read < 0 || bytes_read == sizeof(event->file_name)) {
        if (bytes_read < 0)
            buffer[0] = '\0';
        event->capture_errors |= destination ? FILE_NEW_NAME_ERROR : FILE_NAME_ERROR;
    }
}

/* Inode + filesystem device identify a file across path changes and hard links.
 * A creation hook can have a negative dentry: no inode exists yet. */
static __always_inline void capture_inode(struct file_event *event, struct dentry *dentry)
{
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (inode) {
        event->inode = BPF_CORE_READ(inode, i_ino);
        event->dev = BPF_CORE_READ(inode, i_sb, s_dev);
        event->mode = BPF_CORE_READ(inode, i_mode);
        event->owner_uid = BPF_CORE_READ(inode, i_uid.val);
        event->owner_valid = 1;
    }
}

/* Count incomplete records, but keep them available to the collector. */
static __always_inline void submit_event(struct file_event *event)
{
    __u32 errors = event->capture_errors;
    /* The hard-link hook never supplies the source mount. */
    if (event->type == FILE_LINK)
        errors &= ~FILE_PATH_ERROR;
    if (errors)
        count_stat(FILE_STAT_CAPTURE_FAILURE);
    bpf_ringbuf_submit(event, 0);
}

/* All records describe attempts/checks, not completed filesystem operations.
 * Always preserve earlier BPF LSM decisions, including on telemetry failure. */

/* Capture the full path and requested open flags before the operation completes. */
SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file, int ret)
{
    struct file_event *event = reserve_event(FILE_OPEN, ret);
    if (!event)
        return ret;

    capture_path(event, &file->f_path, false);
    capture_name(event, BPF_CORE_READ(file, f_path.dentry), false);
    capture_inode(event, BPF_CORE_READ(file, f_path.dentry));
    event->flags = BPF_CORE_READ(file, f_flags);

    submit_event(event);
    return ret;
}

/* A permission mask is a check, not the number of bytes read or written. */
SEC("lsm/file_permission")
int BPF_PROG(file_permission, struct file *file, int mask, int ret)
{
    /* Independently attempt both records when both permission bits are set. */
    for (int i = 0; i < 2; i++) {
        if (!(mask & (i == 0 ? MAY_READ : MAY_WRITE)))
            continue;
        struct file_event *event = reserve_event(i == 0 ? FILE_READ : FILE_WRITE, ret);
        if (!event)
            continue;
        capture_path(event, &file->f_path, false);
        capture_name(event, BPF_CORE_READ(file, f_path.dentry), false);
        capture_inode(event, BPF_CORE_READ(file, f_path.dentry));
        submit_event(event);
    }
    return ret;
}

/* Capture creation of regular files, FIFOs, and device nodes. RDEV is distinct from DEV. */
SEC("lsm/path_mknod")
int BPF_PROG(path_mknod, const struct path *dir, struct dentry *dentry,
             umode_t mode, unsigned int dev, int ret)
{
    struct file_event *event = reserve_event(FILE_CREATE, ret);
    if (!event)
        return ret;

    capture_path(event, dir, false);
    capture_name(event, dentry, false);
    capture_inode(event, dentry);
    event->mode = mode;
    event->rdev = dev;
    event->dev = BPF_CORE_READ(dir, dentry, d_inode, i_sb, s_dev);
    submit_event(event);
    return ret;
}

/* Keep the parent path, basename, and inode before unlink can remove the name. */
SEC("lsm/path_unlink")
int BPF_PROG(path_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
    struct file_event *event = reserve_event(FILE_DELETE, ret);
    if (!event)
        return ret;

    capture_path(event, dir, false);
    capture_name(event, dentry, false);
    capture_inode(event, dentry);

    submit_event(event);
    return ret;
}

/* Capture the requested directory mode; the new inode may not exist yet. */
SEC("lsm/path_mkdir")
int BPF_PROG(path_mkdir, const struct path *dir, struct dentry *dentry,
             umode_t mode, int ret)
{
    struct file_event *event = reserve_event(DIR_CREATE, ret);
    if (!event)
        return ret;

    capture_path(event, dir, false);
    capture_name(event, dentry, false);
    capture_inode(event, dentry);
    event->mode = mode;
    event->dev = BPF_CORE_READ(dir, dentry, d_inode, i_sb, s_dev);
    submit_event(event);
    return ret;
}

/* Capture directory identity before removal. */
SEC("lsm/path_rmdir")
int BPF_PROG(path_rmdir, const struct path *dir, struct dentry *dentry, int ret)
{
    struct file_event *event = reserve_event(DIR_DELETE, ret);
    if (!event)
        return ret;

    capture_path(event, dir, false);
    capture_name(event, dentry, false);
    capture_inode(event, dentry);

    submit_event(event);
    return ret;
}

/* Keep the literal target, including relative targets; do not resolve it here. */
SEC("lsm/path_symlink")
int BPF_PROG(path_symlink, const struct path *dir, struct dentry *dentry,
             const char *old_name, int ret)
{
    struct file_event *event = reserve_event(FILE_SYMLINK, ret);
    if (!event)
        return ret;

    capture_path(event, dir, false);
    capture_name(event, dentry, false);
    capture_inode(event, dentry);
    int bytes_read = bpf_probe_read_kernel_str(event->new_path, sizeof(event->new_path), old_name);
    if (bytes_read < 0 || bytes_read == sizeof(event->new_path)) {
        if (bytes_read < 0)
            event->new_path[0] = '\0';
        event->capture_errors |= FILE_NEW_PATH_ERROR;
    }
    submit_event(event);
    return ret;
}

/* Keep both parent/name pairs and flags, including RENAME_EXCHANGE. */
SEC("lsm/path_rename")
int BPF_PROG(path_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry,
             unsigned int flags, int ret)
{
    struct file_event *event = reserve_event(FILE_RENAME, ret);
    if (!event)
        return ret;

    capture_path(event, old_dir, false);
    capture_path(event, new_dir, true);
    capture_name(event, old_dentry, false);
    capture_name(event, new_dentry, true);
    capture_inode(event, old_dentry);
    event->rename_flags = flags;
    submit_event(event);
    return ret;
}

/* The new link has a destination path; the source is identified by inode and device. */
SEC("lsm/path_link")
int BPF_PROG(path_link, struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry, int ret)
{
    struct file_event *event = reserve_event(FILE_LINK, ret);
    if (!event)
        return ret;
    /* The hook supplies no source mount/path: inode+dev identify the source. */
    event->capture_errors |= FILE_PATH_ERROR;
    capture_name(event, old_dentry, false);
    capture_inode(event, old_dentry);
    capture_path(event, new_dir, true);
    capture_name(event, new_dentry, true);
    submit_event(event);
    return ret;
}

/* Record the requested new mode rather than only the current inode mode. */
SEC("lsm/path_chmod")
int BPF_PROG(path_chmod, const struct path *path, umode_t mode, int ret)
{
    struct file_event *event = reserve_event(FILE_CHMOD, ret);
    if (!event)
        return ret;

    capture_path(event, path, false);
    capture_inode(event, BPF_CORE_READ(path, dentry));
    event->mode = mode;
    submit_event(event);
    return ret;
}

/* BPF_PROG2 handles the kuid_t/kgid_t struct arguments correctly. */
SEC("lsm/path_chown")
int BPF_PROG2(path_chown, const struct path *, path, kuid_t, uid, kgid_t, gid, int, ret)
{
    struct file_event *event = reserve_event(FILE_CHOWN, ret);
    if (!event)
        return ret;

    capture_path(event, path, false);
    capture_inode(event, BPF_CORE_READ(path, dentry));
    event->new_uid = uid.val;
    event->new_gid = gid.val;
    submit_event(event);
    return ret;
}

/* Observe truncate checks, including truncation without an ordinary write. */
SEC("lsm/path_truncate")
int BPF_PROG(path_truncate, const struct path *path, int ret)
{
    struct file_event *event = reserve_event(FILE_TRUNCATE, ret);
    if (!event)
        return ret;

    capture_path(event, path, false);
    capture_inode(event, BPF_CORE_READ(path, dentry));

    submit_event(event);
    return ret;
}

char LICENSE[] SEC("license") = "GPL";
