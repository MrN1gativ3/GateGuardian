#ifndef EVENTS_H
#define EVENTS_H

#ifdef __BPF__

typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;

#else

#include <stdint.h>

#endif
enum file_event_type {
    FILE_CREATE,
    FILE_OPEN,
    FILE_READ,
    FILE_WRITE,
    FILE_DELETE,
    FILE_RENAME,
    FILE_LINK,
    FILE_SYMLINK,
    FILE_CHMOD,
    FILE_CHOWN,
};


struct file_event {

    uint64_t timestamp;

    uint32_t pid;
    uint32_t gid;
    uint32_t uid;
    uint32_t tgid;

    char comm[16];
    char path[256];
    char new_path[256];
    char file_name[256];

    uint64_t  inode;
    uint64_t  dev;

    uint32_t flags;
    uint32_t mode;

    enum file_event_type type;
};


#endif
