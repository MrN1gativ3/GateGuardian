#include "vmlinux.h"
#include "../include/events.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* 
 * This is the ring buffer map which we will use to send the events generated inside the kernel to the userspace.
 * The BPF program will reserve some space in this buffer, * fill the event structure and then submit it.
 * The loader will read these events from the other side. 
 */


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} eventsBuffer SEC(".maps");

/*
 * This LSM hook gets called when a process opens a file. 
 * The `file` argument gives us the struct file object for the file which is being opened. 
 */

SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file){
    struct file_event *event;

    /*
     * Reserve some space in the ring buffer for our event.
     * bpf_ringbuf_reserve() returns a pointer to that space where we can store our file_event.
     * If the ring buffer is full or the reservation fails, * it will return NULL. 
     */

    event = bpf_ringbuf_reserve(
            &eventsBuffer, 
            sizeof(*event), 
            0
    );

    if(!event){
        return 0;
    }

   
    // Tell the userspace which type of event this is.
    // We are using the same file_event structure for all file operations, so the type field tells us what actually happened. 
    
    event->type = FILE_OPEN;


   
    /* Get the PID and TGID of the process which caused this file open event.
     * bpf_get_current_pid_tgid() returns a 64-bit value.
     * Lower 32 bits -> PID * Upper 32 bits -> TGID */

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event->pid = (u32)pid_tgid;
    event->tgid = pid_tgid >> 32;
    event->uid = (u32)uid_gid;
    event->gid = uid_gid >> 32;


    // Get the name of the process which generated the event. This is the comm value maintained by the kernel. 
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
  
    

    // Store the timestamp of when this event happened. This will be useful later when we start correlating events from different sensors.
    event->timestamp = bpf_ktime_get_ns();
  
    
    /* Now we need to get the actual file name.
     * The struct file contains a path, and the path contains a dentry.
     * Roughly:
     * struct file 
     *      |
     *      +-- f_path 
     *              | 
     *              +-- dentry 
     * We use BPF_CORE_READ() here instead of directly accessing the kernel pointer. */

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);


    /* The dentry contains d_name.
     * d_name is a struct qstr, which contains information about the name of this dentry.
     * qstr basically contains: 
     *          hash -> hash of the name 
     *          len -> length of the name 
     *          name -> pointer to the actual name 
     * We are interested in the name pointer here. */

    struct qstr qstr_name = BPF_CORE_READ(dentry, d_name);


    /* qstr_name.name is a pointer to the actual filename stored in kernel memory.
     * We cannot just assign this pointer to event->file_name.
     * That would only copy the address, not the actual string.
     * We also cannot directly dereference the kernel pointer.
     * So we use bpf_probe_read_kernel_str() to safely copy the string from kernel memory into our event structure. */

    int ret = bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), qstr_name.name);
   


    // If reading the filename failed, we don't want to send an incomplete event to userspace. Since we already reserved space in the ring buffer, we have to discard that reservation before returning. 

    if (ret < 0) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // Everything we needed has been filled into the event. Submit it to the ring buffer so the userspace loader can pick it up.
    bpf_ringbuf_submit(event, 0);
    return 0;
    
}


char LICENSE[] SEC("license") = "GPL";
