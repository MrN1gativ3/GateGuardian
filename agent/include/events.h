#ifndef EVENTS_H
#define EVENTS_H

#ifdef __BPF__

typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;

#else

#include <stdint.h>

#endif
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
    char new_file_name[256];

    uint64_t  inode;
    uint64_t  dev;

    uint32_t flags;
    uint32_t mode;

    enum file_event_type type;
};


#endif
