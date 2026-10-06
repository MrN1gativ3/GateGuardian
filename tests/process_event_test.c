#define main process_loader_main
#include "../agent/loader/loader.c"
#undef main
#include <assert.h>
#include <string.h>
#include "../agent/include/exec_policy.h"

int main(void)
{
    /* Exercise the exact decision function used by the kernel policy. */
    assert(process_exec_decision(0, PROCESS_TMPFS_MAGIC, 0, 0, 0) == 0);
    assert(process_exec_decision(1, PROCESS_TMPFS_MAGIC, 0, 0, 0) == -EPERM);
    assert(process_exec_decision(1, PROCESS_HUGETLBFS_MAGIC, 0, 0, 0) == -EPERM);
    assert(process_exec_decision(1, PROCESS_TMPFS_MAGIC, 1, 0, 0) == 0);
    assert(process_exec_decision(1, 0xef53, 0, 0, 0) == 0);
    assert(process_exec_decision(1, PROCESS_TMPFS_MAGIC, 0, 0, 1) == 0);
    assert(process_exec_decision(1, PROCESS_TMPFS_MAGIC, 0, -EACCES, 0) == -EACCES);
    assert(process_exec_decision(0, PROCESS_TMPFS_MAGIC, 0, -EACCES, 1) == -EACCES);

    struct process_event e = { .type = PROCESS_EXIT, .exit_code = 7 << 8 };
    assert(process_event_handler(NULL, &e, sizeof(e) - 1) == -EINVAL);
    stopping = 1;
    assert(process_event_handler(NULL, &e, sizeof(e)) == -EINTR);
    stopping = 0;
    FILE *output = tmpfile();
    assert(output);
    int saved = dup(fileno(stdout));
    assert(saved >= 0);
    fflush(stdout);
    assert(dup2(fileno(output), fileno(stdout)) >= 0);
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.exit_code = SIGTERM;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.type = PROCESS_EXEC;
    e.args_size = PROCESS_ARGS_CAPACITY + 1;
    assert(process_event_handler(NULL, &e, sizeof(e)) == -EINVAL);
    e.args_size = 0;
    memset(e.filename, 'x', sizeof(e.filename));
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    memcpy(e.comm, "bad\n\033]", 7);
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    /* Empty arguments, whitespace, and controls must keep their boundaries. */
    memset(e.filename, 0, sizeof(e.filename));
    memcpy(e.args, "tool\0\0two words\0bad\n\033]\0", 23);
    e.argc = 4;
    e.args_size = 23;
    e.exec_flags = PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    memcpy(e.args, "partial", 7);
    e.argc = 1;
    e.args_size = 7;
    e.exec_flags = PROCESS_EXEC_ARGS_TRUNCATED;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.type = PROCESS_EXEC_BLOCKED;
    e.policy_ret = -EPERM;
    e.exec_flags = PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED;
    e.args_size = 0;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.type = PROCESS_PTRACE;
    e.syscall_started_ns = 100;
    e.timestamp = 200;
    e.target_pid_arg = 123;
    e.target_pid_valid = 1;
    e.ptrace_request = 16;
    e.syscall_ret = -ESRCH;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.type = PROCESS_VM_WRITE;
    e.local_iov_count = 2;
    e.remote_iov_count = 2;
    e.syscall_ret = 8; /* Positive result can be only a partial write. */
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.syscall_ret = 0;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    e.syscall_ret = -EFAULT;
    assert(process_event_handler(NULL, &e, sizeof(e)) == 0);
    struct process_memory_event memory = {
        .type = PROCESS_MMAP,
        .timestamp = 200,
        .syscall_started_ns = 100,
        .syscall_ret = 0x12345000,
        .length = 4096,
        .requested_prot = PROT_READ | PROT_WRITE | PROT_EXEC,
        .mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS,
        .mmap_fd = -1,
    };
    assert(process_event_handler(NULL, &memory, sizeof(memory) - 1) == -EINVAL);
    assert(process_event_handler(NULL, &memory, sizeof(memory)) == 0);
    memory.type = PROCESS_MPROTECT;
    memory.syscall_ret = -EINVAL;
    memory.address = 1;
    assert(process_event_handler(NULL, &memory, sizeof(memory)) == 0);
    memory.type = PROCESS_PKEY_MPROTECT;
    memory.syscall_ret = 0;
    memory.pkey = -1;
    memory.requested_prot = PROT_READ;
    memory.personality = READ_IMPLIES_EXEC;
    assert(process_event_handler(NULL, &memory, sizeof(memory)) == 0);
    memory.type = PROCESS_FORK; /* A compact record cannot masquerade as lifecycle data. */
    assert(process_event_handler(NULL, &memory, sizeof(memory)) == -EINVAL);
    memset(&detection, 0, sizeof(detection));
    struct file_event changed = {
        .type = FILE_WRITE, .timestamp = 700, .tgid = 200,
        .process_start_ns = 2000, .inode = 555, .dev = 22,
    };
    assert(!detect_file(&detection, &changed).rules);
    e = (struct process_event){
        .type = PROCESS_EXEC, .timestamp = 800, .pid = 201, .tgid = 201,
        .process_start_ns = 2010, .executable_inode = 555, .executable_dev = 22,
    };
    assert(process_event_handler(&detection, &e, sizeof(e)) == 0);
    fflush(stdout);
    rewind(output);
    char text[30000];
    size_t n = fread(text, 1, sizeof(text) - 1, output);
    text[n] = '\0';
    assert(strstr(text, "bad\\x0a\\x1b\\x5d"));
    assert(!strchr(text, '\033'));
    assert(strstr(text, "EXIT_CODE=[7]"));
    assert(strstr(text, "EXIT_SIGNAL=[15]"));
    assert(strstr(text, "EXEC MONOTONIC_NS="));
    assert(strstr(text, "SOURCE=[process] OUTCOME=[success]"));
    assert(strstr(text, "ARGV0=[tool] ARGV1=[] ARGV2=[two words]"));
    assert(strstr(text, "ARGV3=[bad\\x0a\\x1b\\x5d]"));
    assert(strstr(text, "INDICATOR=[anonymous-memory-exec]"));
    assert(strstr(text, "ARGV_PARTIAL=[partial]"));
    assert(strstr(text, "ARGS_TRUNCATED=[1]"));
    assert(strstr(text, "EXEC_BLOCKED MONOTONIC_NS="));
    assert(strstr(text, "POLICY=[anonymous-memory-exec] POLICY_RET=[-1]"));
    assert(strstr(text, "PTRACE MONOTONIC_NS="));
    assert(strstr(text, "TARGET_PID_ARG=[123] TARGET_PID_VALID=[1]"));
    assert(strstr(text, "SYSCALL_RET=[-3] RESULT=[error] ERRNO=[3] PTRACE_REQUEST=[16]"));
    assert(strstr(text, "SYSCALL_RET=[8] RESULT=[success]"));
    assert(strstr(text, "LOCAL_IOV_COUNT=[2] REMOTE_IOV_COUNT=[2] SYSCALL_FLAGS=[0x0] BYTES_WRITTEN=[8]"));
    assert(strstr(text, "BYTES_WRITTEN=[0]"));
    assert(strstr(text, "SYSCALL_RET=[-14] RESULT=[error] ERRNO=[14]"));
    assert(strstr(text, "REQUESTED_EXEC=[1] REQUESTED_WX=[1]"));
    assert(strstr(text, "MAPPED_ADDR=[0x12345000]"));
    assert(strstr(text, "FD_ARG=[-1] FD_IGNORED=[1]"));
    assert(strstr(text, "INDICATOR=[requested-writable-executable-memory]"));
    assert(strstr(text, "PKEY_ARG=[-1]"));
    assert(strstr(text, "READ_IMPLIES_EXEC=[1]"));
    assert(strstr(text, "ALERT RULE=[FILE_CHANGE_THEN_EXEC]"));
    assert(strstr(text, "PRIOR_FILE_NS=[700] PRIOR_FILE_INODE=[555] PRIOR_FILE_DEV=[22]"));
    assert(strstr(text, "PRIOR_FILE_OUTCOME=[attempt] RELATED_EXEC_NS=[800]"));
    /* A failed protection request must never be labelled as a successful change. */
    const char *failed_memory = strstr(text, "MPROTECT MONOTONIC_NS=");
    assert(failed_memory);
    const char *line_end = strchr(failed_memory, '\n');
    assert(line_end);
    const char *indicator = strstr(failed_memory, "INDICATOR=");
    assert(!indicator || indicator > line_end);
    assert(dup2(saved, fileno(stdout)) >= 0);
    close(saved);
    fclose(output);
    return 0;
}
