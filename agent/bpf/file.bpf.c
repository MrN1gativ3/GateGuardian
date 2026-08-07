#include "vmlinux.h"
#include "../include/events.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>


/** 
  This is ring buffer map to store the event from the kernel bufer dispatch 
 **/ 

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} eventsBuffer SEC(".maps");

// In the funciton name f will denote the `file` and d will denote the `directory` its just for ease 

SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file){
    struct file_event *event;

    // reserving ring buffer space for the file_event structure 
    event = bpf_ringbuf_reserve(&eventsBuffer, sizeof(*event), 0);

    if(!event){
        return 0;
    }

    // setting the event type 
    event->type = FILE_OPEN;


    // fucntion call to get uid, gid, pid, tgid of the process its get the 64 bit value were the first half is gid, tgig  and the other half carries the 32 bit value of uid, pid 
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
  
    event->pid = (u32)pid_tgid;
    event->tgid = pid_tgid >> 32;
    event->uid = (u32)uid_gid;
    event->gid = uid_gid >> 32;
    event->timestamp = bpf_ktime_get_ns();
  
     
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);

    struct qstr qstr_name = BPF_CORE_READ(dentry, d_name);

    int ret = bpf_probe_read_kernel_str(event->file_name, sizeof(event->file_name), qstr_name.name);
   
    if (ret < 0) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
    
}


char LICENSE[] SEC("license") = "GPL";
