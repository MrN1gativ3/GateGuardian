#include <bpf/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_tracing.h>


/** 
    This will monitor all the events related to file e.g create, wirte, read...
 **/ 
 
enum file_event_type{
    FILE_CRATE,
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
    u64 timestamp;

    u32 pid;
    u32 gid;
    u32 uid;
    u32 tgid;

    char cmd[16];
    char path[256];
    char new_path[256];

    u64 inode;
    u64 dev;

    u32 flags;
    u32 mode;

    enum file_event_type type;
};


// Directory Operation 
SEC("lms/path_mkdir")
SEC("lms/path_rmdir")
SEC("lms/inode_mkdir")
SEC("lms/inode_rmdir")
// File Creation
SEC("lms/inode_create")
SEC("lms/inode_mknod")
SEC("lms/path_mknod")
// File Deletion
SEC("lms/path_unlink")
SEC("lms/inode_unlink")
// Hardlink
SEC("lms/path_link")
SEC("lms/inode_link")
// Symlink
SEC("lms/path_symlink")
SEC("lms/inode_symlink")
// Rename
SEC("lms/path_rename")
SEC("lms/inode_rename")
// Read
SEC("lms/inode_readlink")
// Open
SEC("lms/file_open")
// Permission
SEC("lms/path_chmod")
SEC("lms/path_chown")

