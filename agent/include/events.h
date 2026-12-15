#ifndef EVENTS_H
#define EVENTS_H

/* Shared binary layout: rebuild both BPF objects and loaders after changes.
 * Fixed-width fields keep the kernel/userspace record interpretation consistent. */
#ifdef __BPF__

typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef int int32_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;

#else

#include <stdint.h>

#endif
enum file_capture_error {
    FILE_PATH_ERROR = 1,
    FILE_NEW_PATH_ERROR = 2,
    FILE_NAME_ERROR = 4,
    FILE_NEW_NAME_ERROR = 8,
    FILE_METADATA_ERROR = 16,
};

enum file_stat_index {
    FILE_STAT_BUFFER_FULL,
    FILE_STAT_CAPTURE_FAILURE,
    FILE_STAT_COUNT,
};

enum file_event_type {
    FILE_OPEN     = 1,
    FILE_READ     = 2,
    FILE_WRITE    = 3,
    FILE_DELETE   = 4,
    FILE_RENAME   = 5,
    FILE_LINK     = 6,
    FILE_SYMLINK  = 7,
    FILE_CHMOD    = 8,
    FILE_CHOWN    = 9,
    FILE_CREATE   = 10,
    DIR_CREATE    = 11,
    DIR_DELETE    = 12,
    FILE_TRUNCATE = 13,
};


/* File hooks observe attempts/checks, not completed filesystem operations. */
struct file_event {
    uint64_t timestamp; /* Monotonic nanoseconds, not wall-clock time. */
    uint64_t process_start_ns; /* Group leader birth; disambiguates PID reuse. */

    uint32_t pid;
    uint32_t gid;
    uint32_t uid;
    uint32_t tgid;

    char comm[16];
    /* Full path for file hooks; parent path + basename for directory hooks. */
    char path[4096];
    char file_name[256];

    uint64_t inode;
    uint64_t dev;

    uint32_t flags;
    uint32_t mode;

    uint32_t type;
    uint32_t capture_errors;
    uint32_t rename_flags;
    uint32_t new_uid; /* UINT32_MAX means leave ownership unchanged. */
    uint32_t new_gid;
    uint32_t owner_uid; /* Current inode owner when owner_valid is set. */
    uint32_t owner_valid;
    uint32_t rdev; /* Device-node number, separate from filesystem dev. */
    int lsm_ret; /* Prior BPF LSM decision, not syscall outcome. */
    uint32_t reserved; /* Align the optional tail to a ring buffer word. */
    /* Only rename, hard link, and symlink records carry this tail. */
    char new_path[4096];
    char new_file_name[256];
};

#define GG_FILE_EVENT_BASE_SIZE __builtin_offsetof(struct file_event, new_path)

static inline unsigned int gg_file_event_size(uint32_t type)
{
    return type == FILE_RENAME || type == FILE_LINK || type == FILE_SYMLINK ?
        sizeof(struct file_event) : GG_FILE_EVENT_BASE_SIZE;
}

enum process_capture_error {
    PROCESS_METADATA_ERROR = 1,
    PROCESS_FILENAME_ERROR = 2,
    PROCESS_EXECUTABLE_ERROR = 4,
    PROCESS_ARGUMENT_ERROR = 8,
};

/* These describe executable properties, not a malware verdict. */
enum process_exec_flag {
    PROCESS_EXEC_MEMORY_FS = 1, /* tmpfs or hugetlbfs backing. */
    PROCESS_EXEC_UNLINKED = 2,  /* No directory links at observation time. */
    PROCESS_EXEC_MEMFD_NAME = 4, /* Kernel basename starts with memfd:. */
    PROCESS_EXEC_ARGS_TRUNCATED = 8,
};

#define PROCESS_ARGS_CAPACITY 1024

enum process_stat_index {
    PROCESS_STAT_BUFFER_FULL,
    PROCESS_STAT_CAPTURE_FAILURE,
    PROCESS_STAT_POLICY_BLOCKED,
    PROCESS_STAT_POLICY_READ_FAILURE,
    PROCESS_STAT_SYSCALL_TRACKING_FAILURE,
    PROCESS_STAT_SYSCALL_UNMATCHED_EXIT,
    PROCESS_STAT_COUNT,
};

enum process_event_type {
    PROCESS_FORK = 0,
    PROCESS_EXEC = 1,
    PROCESS_EXIT = 2,
    PROCESS_EXEC_BLOCKED = 3,
    PROCESS_PTRACE = 4,
    PROCESS_VM_WRITE = 5,
    PROCESS_MMAP = 6,
    PROCESS_MPROTECT = 7,
    PROCESS_PKEY_MPROTECT = 8,
    PROCESS_MUNMAP = 9,
};

/* PID identifies a thread, TGID its process. EXIT is an individual task exit. */
struct process_event {
    uint64_t timestamp; /* Monotonic nanoseconds, not wall-clock time. */
    uint64_t process_start_ns; /* Group leader boot-time birth; disambiguates PID reuse. */
    uint64_t parent_start_ns; /* Real parent's group-leader birth time. */

    uint32_t pid;
    uint32_t ppid; /* Real parent TGID; can differ from fork creator. */

    uint32_t tgid;
    uint32_t uid;
    uint32_t gid;

    uint32_t exit_code; /* Raw kernel wait-status encoding; valid on EXIT. */

    char comm[16];
    char parent_comm[16];

    char filename[4096];

    uint32_t euid;
    uint32_t egid;
    uint32_t creator_pid; /* Task that created this child; valid on FORK. */
    uint32_t creator_tgid;
    uint32_t old_pid; /* Thread ID before successful exec; valid on EXEC. */
    uint32_t capture_errors;

    uint32_t type;
    int policy_ret; /* Valid on EXEC_BLOCKED: this sensor's denial. */

    /* EXEC-only identity describes the loaded executable (e.g. script interpreter). */
    uint64_t executable_inode;
    uint64_t executable_dev;
    uint64_t executable_fs_magic;
    uint32_t executable_nlink;
    uint32_t exec_flags;
    char executable_name[256];

    /* Raw NUL-separated arguments from the new process image. No environment. */
    uint32_t argc; /* Total argument count; capture can be shorter. */
    uint32_t args_size; /* Valid bytes in args, including argument separators. */
    char args[PROCESS_ARGS_CAPACITY];

    /* PTRACE/VM_WRITE: pair syscall entry arguments with its completed result.
     * Target is the supplied PID/TID in the caller's PID namespace, not a
     * resolved host TGID. PTRACE_TRACEME ignores its target argument. */
    uint64_t syscall_started_ns;
    int64_t syscall_ret; /* Raw kernel result: nonnegative success, negative errno. */
    int32_t target_pid_arg;
    uint32_t target_pid_valid;
    uint64_t ptrace_request;
    uint64_t local_iov_count;
    uint64_t remote_iov_count;
    uint64_t syscall_flags;

};

/* Memory calls are frequent: use a compact record on the same process ring,
 * instead of transporting empty filename/argv arrays for every mapping.
 * Permissions are syscall requests, not a snapshot of effective VMA flags. */
struct process_memory_event {
    uint64_t timestamp;
    uint64_t process_start_ns;
    uint64_t syscall_started_ns;
    int64_t syscall_ret;
    uint64_t address; /* mmap hint or mprotect start; result is separate. */
    uint64_t length;
    uint64_t requested_prot;
    uint64_t mmap_flags;
    uint64_t mmap_offset;

    uint32_t pid;
    uint32_t tgid;
    uint32_t uid;
    uint32_t gid;
    uint32_t type;
    uint32_t capture_errors;
    uint32_t personality; /* Captured at entry; READ_IMPLIES_EXEC can matter. */
    int32_t mmap_fd; /* Meaningful only for file-backed mmap requests. */
    int32_t pkey; /* Meaningful only for pkey_mprotect; -1 means normal handling. */
    char comm[16];
};

enum network_capture_error {
    NETWORK_METADATA_ERROR = 1,
    NETWORK_ADDRESS_ERROR = 2,
    NETWORK_PROTOCOL_ERROR = 4,
    NETWORK_ADDRESS_NOT_REQUESTED = 8,
};

enum network_stat_index {
    NETWORK_STAT_BUFFER_FULL,
    NETWORK_STAT_CAPTURE_FAILURE,
    NETWORK_STAT_TRACKING_FAILURE,
    NETWORK_STAT_UNMATCHED_EXIT,
    NETWORK_STAT_UNSUPPORTED_FAMILY,
    NETWORK_STAT_COUNT,
};

enum network_event_type {
    NETWORK_CONNECT = 1,
    NETWORK_BIND = 2,
    NETWORK_ACCEPT = 3,
};

/* Addresses remain in network byte order. The collector renders them with
 * inet_ntop/ntohs, avoiding ambiguous integer formatting across hosts. */
struct network_event {
    uint64_t timestamp;
    uint64_t process_start_ns;
    uint64_t syscall_started_ns;
    int64_t syscall_ret;

    uint32_t pid;
    uint32_t tgid;
    uint32_t uid;
    uint32_t gid;
    uint32_t type;
    uint32_t capture_errors;
    int32_t socket_fd; /* Listening fd for ACCEPT; requested fd otherwise. */
    uint32_t address_length;
    uint32_t address_family;
    uint32_t scope_id; /* IPv6 only. */
    uint16_t port;
    uint16_t protocol; /* IPPROTO_TCP/IPPROTO_UDP; zero when unavailable. */
    uint8_t address[16];
    char comm[16];
};

#endif
