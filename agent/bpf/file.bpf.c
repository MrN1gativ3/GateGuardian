#include "vmlinux.h"
#include "../include/events.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAY_WRITE 0x02
#define MAY_READ  0x04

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

// lsm hooks 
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
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Copy the filename from the kernel pointer into our event buffer.
    // This gives userspace a standalone filename instead of a kernel pointer.
    if (bpf_probe_read_kernel_str( event->file_name, sizeof(event->file_name), name.name) < 0) {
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

SEC("lsm/file_permission")
int BPF_PROG(file_permission, struct file *file, int mask)
{

    struct file_event *event;

    //--------------------------------------------
    //               FILE READ
    //--------------------------------------------

    if(mask & MAY_READ){

        event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

        if(!event)
            return 0;

        event->type = FILE_READ;

        // Get the process/thread ID and the user/group ID.
        // The returned values contain two 32-bit IDs packed into one 64-bit value.
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        __u64 uid_gid  = bpf_get_current_uid_gid();

        event->pid  = (__u32)pid_tgid;
        event->tgid = (__u32)(pid_tgid >> 32);

        event->uid  = (__u32)uid_gid;
        event->gid  = (__u32)(uid_gid >> 32);


        // process name
        bpf_get_current_comm(&event->comm, sizeof(event->comm));

        // timestamp
        event->timestamp = bpf_ktime_get_ns();


        //--------------------------------------------
        //               FULL PATH
        //--------------------------------------------

        int path_ret = bpf_path_d_path(&file->f_path, event->path, sizeof(event->path));

        if(path_ret < 0){
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        //--------------------------------------------
        //               FILE NAME
        //--------------------------------------------

        struct qstr name;
        if(bpf_core_read(&name, sizeof(name), &file->f_path.dentry->d_name) < 0){
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        // Submit event
        bpf_ringbuf_submit(event, 0);
    }


    //--------------------------------------------
    //               FILE WRITE
    //--------------------------------------------

    if(mask & MAY_WRITE){

        event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

        if(!event)
            return 0;

        event->type = FILE_WRITE;

        // Get the process/thread ID and the user/group ID.
        // The returned values contain two 32-bit IDs packed into one 64-bit value.
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        __u64 uid_gid  = bpf_get_current_uid_gid();

        event->pid  = (__u32)pid_tgid;
        event->tgid = (__u32)(pid_tgid >> 32);

        event->uid  = (__u32)uid_gid;
        event->gid  = (__u32)(uid_gid >> 32);


        // process name
        bpf_get_current_comm(&event->comm, sizeof(event->comm));

        // timestamp
        event->timestamp = bpf_ktime_get_ns();


        //--------------------------------------------
        //               FULL PATH
        //--------------------------------------------

        int path_ret = bpf_path_d_path(&file->f_path, event->path, sizeof(event->path));

        if(path_ret < 0){
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        //--------------------------------------------
        //               FILE NAME
        //--------------------------------------------

        struct qstr name;
        if(bpf_core_read(&name, sizeof(name), &file->f_path.dentry->d_name) < 0){
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
            bpf_ringbuf_discard(event, 0);
            return 0;
        }

        // Submit event
        bpf_ringbuf_submit(event, 0);
    }

    return 0;
}

// path_mknod will detect the file/directory/fifo/block_device/
SEC("lsm/path_mknod")
int BPF_PROG(path_mknod, const struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev) 
{

    struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_CREATE;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               FULL PATH
    //--------------------------------------------

    int path_ret = bpf_path_d_path(dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               FILE NAME 
    //--------------------------------------------

    struct qstr name;
    if(bpf_core_read(&name, sizeof(name), &dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }


    //--------------------------------------------
    //            FILE TYPE / MODE   
    //--------------------------------------------

    event->mode = mode;
    
    event->dev = dev;

    bpf_ringbuf_submit(event, 0);
    
    return 0;

}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink, const struct path *dir, struct dentry *dentry)
{
   struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_DELETE;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               PARENT PATH
    //--------------------------------------------

    int path_ret = bpf_path_d_path(dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               FILE NAME 
    //--------------------------------------------

    struct qstr name;
    if(bpf_core_read(&name, sizeof(name), &dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Submit event
    bpf_ringbuf_submit(event, 0);
    
    return 0;
 
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename, const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{

    struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_RENAME;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               OLD PARENT PATH
    //--------------------------------------------

    int path_ret = bpf_path_d_path(old_dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               OLD FILE NAME 
    //--------------------------------------------

    struct qstr name;
    if(bpf_core_read(&name, sizeof(name), &old_dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               NEW PARENT PATH
    //--------------------------------------------

    int new_path_ret = bpf_path_d_path(new_dir, event->new_path, sizeof(event->new_path));

    if(new_path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               NEW FILE NAME 
    //--------------------------------------------

    if(bpf_core_read(&name, sizeof(name), &new_dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->new_file_name, sizeof(event->new_file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Submit event
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

SEC("lsm/path_mkdir")
int BPF_PROG(path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode) 
{

    struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = DIR_CREATE;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               PARENT DIRECTORY PATH 
    //--------------------------------------------

    int path_ret = bpf_path_d_path(dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               DIRECTORY NAME 
    //--------------------------------------------

    struct qstr name;
    if(bpf_core_read(&name, sizeof(name), &dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    event->mode = mode;

    // Submit event
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}
SEC("lsm/path_rmdir")
int BPF_PROG(path_rmdir, const struct path *dir, struct dentry *dentry)
{

    struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = DIR_DELETE;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               PARENT DIRECTORY PATH 
    //--------------------------------------------

    int path_ret = bpf_path_d_path(dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               DIRECTORY NAME 
    //--------------------------------------------

    struct qstr name;
    if(bpf_core_read(&name, sizeof(name), &dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Submit event
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

SEC("lsm/path_symlink")
int BPF_PROG(path_symlink, const struct path *dir, struct dentry *dentry, const char *old_name)
{

    struct file_event *event;

    //
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_SYMLINK;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               PARENT DIRECTORY PATH
    //--------------------------------------------

    int path_ret = bpf_path_d_path(dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               SYMLINK NAME
    //--------------------------------------------

    struct qstr name;
    if(bpf_core_read(&name, sizeof(name), &dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               SYMLINK TARGET
    //--------------------------------------------

    if(bpf_probe_read_kernel_str(event->new_path, sizeof(event->new_path), old_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Submit event
    bpf_ringbuf_submit(event, 0);

    return 0;
}

SEC("lsm/path_link")
int BPF_PROG(path_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{

    struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_LINK;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               OLD FILE NAME 
    //--------------------------------------------

    struct qstr old_name;
    if(bpf_core_read(&old_name, sizeof(old_name), &old_dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), old_name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               NEW PARENT PATH 
    //--------------------------------------------

    int path_ret = bpf_path_d_path(new_dir, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               NEW LINK NAME 
    //--------------------------------------------

    struct qstr new_name;
    if(bpf_core_read(&new_name, sizeof(new_name), &new_dentry->d_name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    if(bpf_probe_read_kernel_str(event->new_file_name, sizeof(event->new_file_name), new_name.name) < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Submit event
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

SEC("lsm/path_chmod")
int BPF_PROG(path_chmod, const struct path *path, umode_t mode)
{

    struct file_event *event;
    
    // 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_CHMOD;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               FULL PATH 
    //--------------------------------------------

    int path_ret = bpf_path_d_path(path, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               NEW MODE 
    //--------------------------------------------

    event->mode = mode;

    // Submit event
    bpf_ringbuf_submit(event, 0);
    
    return 0;
}

SEC("lsm/path_chown")
int BPF_PROG(path_chown, const struct path *path, __u32 uid, __u32 gid)
{

    struct file_event *event;

    //
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event)
        return 0;

    event->type = FILE_CHOWN;

    // Get the process/thread ID and the user/group ID.
    // The returned values contain two 32-bit IDs packed into one 64-bit value.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    event->pid  = (__u32)pid_tgid;
    event->tgid = (__u32)(pid_tgid >> 32);

    event->uid  = (__u32)uid_gid;
    event->gid  = (__u32)(uid_gid >> 32);


    // process name
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    // timestamp
    event->timestamp = bpf_ktime_get_ns();


    //--------------------------------------------
    //               FULL PATH
    //--------------------------------------------

    int path_ret = bpf_path_d_path(path, event->path, sizeof(event->path));

    if(path_ret < 0){
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    //--------------------------------------------
    //               NEW OWNER
    //--------------------------------------------

    event->mode = uid;

    //--------------------------------------------
    //               NEW GROUP
    //--------------------------------------------

    event->flags = gid;

    // Submit event
    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
