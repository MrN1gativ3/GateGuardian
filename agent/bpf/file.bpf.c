#include "vmlinux.h"
#include "../include/events.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} eventsBuffer SEC(".maps");


/*
 * Linux 6.12+
 *
 * Resolve struct path -> full pathname.
 *
 * This kfunc is specifically available to BPF LSM programs.
 * It allows us to convert the kernel's struct path into a
 * human-readable filesystem path.
 */
extern int bpf_path_d_path(const struct path *path, char *buf, size_t buf__sz) __ksym;


SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file)
{
    struct file_event *event;

    
     // Reserve space in the ring buffer for one file event.
     // If the buffer is full, reservation will fail.
   
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0 );

    if (!event)
        return 0;


    // Identify this event as a file-open operation.
    event->type = FILE_OPEN;


    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


   
    // Get the current process name (comm).
    // This is useful for identifying which process generated the event.
     
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    
     // Store the event timestamp using the kernel's monotonic clock.
     // The value is returned in nanoseconds.
   
    event->timestamp = bpf_ktime_get_ns();


     // ----------------------------------------------------
     // FULL PATH
     // ----------------------------------------------------

    // Convert file->f_path into a complete filesystem path.
    // The result is written directly into the event buffer.
    int path_ret = bpf_path_d_path(&file->f_path,event->path, sizeof(event->path));

    if (path_ret < 0) {
        // Discard the reserved event if the path cannot be resolved.
        bpf_ringbuf_discard(event, 0);
        return 0;
    }


     // ----------------------------------------------------
     // FILE NAME
     // ----------------------------------------------------

    // struct qstr contains the dentry's filename and its length.
    // We first copy the qstr structure from kernel memory.
    struct qstr name;

    if (bpf_core_read(&name, sizeof(name), &file->f_path.dentry->d_name) < 0) {
        // Discard the event if reading the dentry name fails.
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Copy the filename from the kernel pointer into our event buffer.
    // This gives userspace a standalone filename instead of a kernel pointer.
    if (bpf_probe_read_kernel_str( event->file_name, sizeof(event->file_name), name.name) < 0) {
        // Discard the event if the filename cannot be copied safely.
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Capture the file's current open/status flags.
    // Userspace can later decode these flags into values such as
    // O_RDONLY, O_WRONLY, O_CREAT, O_TRUNC, O_APPEND, etc.
    event->flags = BPF_CORE_READ(file, f_flags);


    // Submit the completed event to the ring buffer.
    // After this point, userspace can receive the event.
    bpf_ringbuf_submit(event, 0);

    return 0;
}



char LICENSE[] SEC("license") = "GPL";
