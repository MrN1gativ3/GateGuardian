#include "../agent/loader/detection.h"
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>

int main(void)
{
    struct detector detector = {0};
    struct process_memory_event memory = {
        .type = PROCESS_MMAP, .tgid = 10, .process_start_ns = 1,
        .timestamp = 100, .syscall_started_ns = 90,
        .syscall_ret = 4096, .length = 4096,
        .requested_prot = PROT_READ | PROT_WRITE, .mmap_flags = MAP_ANONYMOUS,
    };
    assert(!detect_memory(&detector, &memory).rules);
    memory.type = PROCESS_MPROTECT;
    memory.address = 4096;
    memory.syscall_ret = 0;
    memory.timestamp = 200;
    memory.syscall_started_ns = 190;
    memory.requested_prot = PROT_READ | PROT_EXEC;
    assert(detect_memory(&detector, &memory).rules == DETECT_WRITABLE_MMAP_EXEC);
    struct process_event event = {
        .type = PROCESS_VM_WRITE, .tgid = 10, .process_start_ns = 1,
        .timestamp = 300, .syscall_started_ns = 290,
        .target_pid_valid = 1, .target_pid_arg = 20, .syscall_ret = 4,
    };
    assert(detect_process(&detector, &event).rules ==
           (DETECT_PROCESS_WRITE | DETECT_MEMORY_EXEC_PROCESS_WRITE));
    assert(!detect_process(&detector, &event).rules); /* Cooldown. */
    event.process_start_ns = 2; /* Reused PID must not inherit memory evidence. */
    assert(detect_process(&detector, &event).rules == DETECT_PROCESS_WRITE);
    event.type = PROCESS_EXEC;
    event.exec_flags = PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED;
    assert(detect_process(&detector, &event).rules == DETECT_ANONYMOUS_EXEC);
    event.type = PROCESS_EXEC_BLOCKED;
    event.policy_ret = -1;
    assert(detect_process(&detector, &event).rules == DETECT_POLICY_BLOCK);
    memory.process_start_ns = 2;
    memory.timestamp = 400;
    memory.requested_prot = PROT_WRITE | PROT_EXEC;
    assert(detect_memory(&detector, &memory).rules == DETECT_WX_MEMORY);
    memset(&detector, 0, sizeof(detector));
    memory.type = PROCESS_MMAP;
    memory.syscall_ret = 4096;
    memory.requested_prot = PROT_WRITE;
    assert(!detect_memory(&detector, &memory).rules);
    memory.type = PROCESS_MUNMAP;
    memory.timestamp = 500;
    memory.syscall_ret = 0;
    assert(!detect_memory(&detector, &memory).rules);
    memory.type = PROCESS_MPROTECT;
    memory.timestamp = 600;
    memory.syscall_started_ns = 590;
    memory.requested_prot = PROT_EXEC;
    assert(!detect_memory(&detector, &memory).rules); /* Unmapped evidence discarded. */
    memory.syscall_ret = -1;
    memory.requested_prot |= PROT_WRITE;
    assert(!detect_memory(&detector, &memory).rules); /* Failed request. */
    memory.syscall_ret = 0;
    memory.address = UINT64_MAX;
    assert(!detect_memory(&detector, &memory).rules); /* Overflow guard. */

    memset(&detector, 0, sizeof(detector));
    event = (struct process_event){
        .type = PROCESS_EXEC, .tgid = 42, .process_start_ns = 420,
        .timestamp = 100, .exec_flags = PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED,
    };
    assert(detect_process(&detector, &event).rules == DETECT_ANONYMOUS_EXEC);
    struct network_event network = {
        .type = NETWORK_CONNECT, .tgid = 42, .process_start_ns = 420,
        .timestamp = 200, .syscall_started_ns = 190, .syscall_ret = -ECONNREFUSED,
        .address_family = AF_INET,
    };
    struct detection_result result = detect_network(&detector, &network);
    assert(result.rules == DETECT_ANONYMOUS_EXEC_NETWORK);
    assert(result.prior_anonymous_exec_ns == 100);
    assert(!detect_network(&detector, &network).rules); /* Per-rule cooldown. */
    network.process_start_ns = 421;
    assert(!detect_network(&detector, &network).rules); /* Reused TGID. */

    memory = (struct process_memory_event){
        .type = PROCESS_MPROTECT, .tgid = 50, .process_start_ns = 500,
        .timestamp = 300, .syscall_started_ns = 290, .syscall_ret = 0,
        .address = 4096, .length = 4096, .requested_prot = PROT_EXEC,
    };
    assert(!detect_memory(&detector, &memory).rules);
    network = (struct network_event){
        .type = NETWORK_CONNECT, .tgid = 50, .process_start_ns = 500,
        .timestamp = 400, .syscall_started_ns = 390, .address_family = AF_INET6,
    };
    result = detect_network(&detector, &network);
    assert(result.rules == DETECT_EXEC_MEMORY_NETWORK);
    assert(result.prior_memory_ns == 300);
    network.timestamp += DETECTION_NETWORK_WINDOW_NS + 1;
    network.syscall_started_ns = network.timestamp;
    assert(!detect_network(&detector, &network).rules); /* Evidence expired. */
    network.type = NETWORK_BIND;
    assert(!detect_network(&detector, &network).rules);

    /* File-only detections describe attempts. A writable executable is useful
     * evidence, but is not by itself a malware verdict. */
    memset(&detector, 0, sizeof(detector));
    struct file_event file = {
        .type = FILE_WRITE, .tgid = 70, .process_start_ns = 700,
        .timestamp = 100, .inode = 900, .dev = 8, .mode = 0100755,
    };
    strcpy(file.path, "/tmp/dropper");
    assert(detect_file(&detector, &file).rules == DETECT_EXECUTABLE_FILE_CHANGE);
    assert(!detect_file(&detector, &file).rules); /* Same process/rule cooldown. */
    file.process_start_ns++;
    assert(detect_file(&detector, &file).rules == DETECT_EXECUTABLE_FILE_CHANGE);
    file.timestamp--;
    assert(!detect_file(&detector, &file).rules); /* Stale process evidence. */

    /* Persistence paths must use component boundaries and rename destinations. */
    memset(&detector, 0, sizeof(detector));
    file = (struct file_event){
        .type = FILE_RENAME, .tgid = 71, .process_start_ns = 710,
        .timestamp = 200, .inode = 901, .dev = 8,
    };
    strcpy(file.new_path, "/etc/systemd/system");
    strcpy(file.new_file_name, "agent.service");
    assert(detect_file(&detector, &file).rules == DETECT_PERSISTENCE_FILE_CHANGE);
    memset(&detector, 0, sizeof(detector));
    strcpy(file.new_path, "/etc/systemd/systematic");
    assert(!detect_file(&detector, &file).rules);

    const char *persistence_paths[] = {
        "/etc/ld.so.preload",
        "/etc/crontab",
        "/etc/cron.d/gateguardian-test",
        "/home/alice/.config/autostart/agent.desktop",
        "/home/alice/.ssh/authorized_keys",
    };
    for (size_t i = 0; i < sizeof(persistence_paths) / sizeof(persistence_paths[0]); i++) {
        memset(&detector, 0, sizeof(detector));
        file = (struct file_event){
            .type = FILE_WRITE, .tgid = 71, .process_start_ns = 710,
            .timestamp = 210 + i, .inode = 910 + i, .dev = 8,
        };
        strcpy(file.path, persistence_paths[i]);
        assert(detect_file(&detector, &file).rules == DETECT_PERSISTENCE_FILE_CHANGE);
    }

    memset(&detector, 0, sizeof(detector));
    file = (struct file_event){
        .type = FILE_CHMOD, .tgid = 72, .process_start_ns = 720,
        .timestamp = 300, .inode = 902, .dev = 8, .mode = 0755,
    };
    strcpy(file.path, "/tmp/new-tool");
    assert(detect_file(&detector, &file).rules == DETECT_EXECUTABLE_PERMISSION_CHANGE);

    /* Missing paths suppress path rules without discarding independent mode evidence. */
    memset(&detector, 0, sizeof(detector));
    file = (struct file_event){
        .type = FILE_CREATE, .tgid = 73, .process_start_ns = 730,
        .timestamp = 400, .mode = 0100755, .capture_errors = FILE_PATH_ERROR,
    };
    strcpy(file.path, "/etc/systemd/system");
    strcpy(file.file_name, "hidden.service");
    assert(detect_file(&detector, &file).rules == DETECT_EXECUTABLE_FILE_CHANGE);
    memset(&detector, 0, sizeof(detector));
    file.mode = 0;
    file.capture_errors = FILE_NAME_ERROR;
    assert(!detect_file(&detector, &file).rules);
    memset(file.path, 'x', sizeof(file.path));
    file.capture_errors = 0;
    assert(!detect_file(&detector, &file).rules); /* Unterminated input is rejected. */

    /* A later successful exec of the same inode links back to a permitted file
     * mutation attempt. Denied attempts and expired evidence never correlate. */
    memset(&detector, 0, sizeof(detector));
    file = (struct file_event){
        .type = FILE_WRITE, .tgid = 80, .process_start_ns = 800,
        .timestamp = 500, .inode = 1000, .dev = 9, .mode = 0100644,
    };
    strcpy(file.path, "/tmp/staged");
    assert(!detect_file(&detector, &file).rules);
    event = (struct process_event){
        .type = PROCESS_EXEC, .tgid = 81, .process_start_ns = 810,
        .timestamp = 600, .executable_inode = 1000, .executable_dev = 9,
    };
    result = detect_process(&detector, &event);
    assert(result.rules == DETECT_FILE_CHANGE_THEN_EXEC);
    assert(result.prior_file_ns == 500);
    assert(result.prior_file_inode == 1000);
    assert(result.prior_file_dev == 9);
    assert(result.file_tgid == 80);
    assert(result.file_process_start_ns == 800);
    assert(result.exec_tgid == 81);
    assert(result.exec_process_start_ns == 810);

    memset(&detector, 0, sizeof(detector));
    file.lsm_ret = -EACCES;
    assert(!detect_file(&detector, &file).rules);
    assert(!detect_process(&detector, &event).rules);

    memset(&detector, 0, sizeof(detector));
    file.lsm_ret = 0;
    assert(!detect_file(&detector, &file).rules);
    event.timestamp = file.timestamp + DETECTION_FILE_EXEC_WINDOW_NS + 1;
    assert(!detect_process(&detector, &event).rules);

    /* Delivery order across ring buffers must not change time-ordered evidence. */
    memset(&detector, 0, sizeof(detector));
    event = (struct process_event){
        .type = PROCESS_EXEC, .tgid = 90, .process_start_ns = 900,
        .timestamp = 900, .executable_inode = 1100, .executable_dev = 10,
    };
    assert(!detect_process(&detector, &event).rules);
    file = (struct file_event){
        .type = FILE_RENAME, .tgid = 91, .process_start_ns = 910,
        .timestamp = 800, .inode = 1100, .dev = 10,
    };
    result = detect_file(&detector, &file);
    assert(result.rules == DETECT_FILE_CHANGE_THEN_EXEC);
    assert(result.prior_file_ns == 800);
    assert(result.related_exec_ns == 900);
    assert(result.file_tgid == 91);
    assert(result.file_process_start_ns == 910);
    assert(result.exec_tgid == 90);
    assert(result.exec_process_start_ns == 900);

    memset(&detector, 0, sizeof(detector));
    file = (struct file_event){
        .type = FILE_WRITE, .tgid = 100, .process_start_ns = 1000,
        .timestamp = 1000, .dev = 11,
    };
    for (size_t i = 0; i <= DETECTION_FILE_CAPACITY; i++) {
        file.inode = 2000 + i;
        file.timestamp++;
        assert(!detect_file(&detector, &file).rules);
    }
    assert(detector.file_evictions == 1);

    /* File-rule cooldown bookkeeping must not advance process correlation time;
     * separate ring buffers can deliver this older process record afterward. */
    memset(&detector, 0, sizeof(detector));
    file = (struct file_event){
        .type = FILE_WRITE, .tgid = 120, .process_start_ns = 1200,
        .timestamp = 2000, .inode = 3000, .dev = 12, .mode = 0100755,
    };
    assert(detect_file(&detector, &file).rules == DETECT_EXECUTABLE_FILE_CHANGE);
    event = (struct process_event){
        .type = PROCESS_EXEC, .tgid = 120, .process_start_ns = 1200,
        .timestamp = 1900,
        .exec_flags = PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED,
    };
    assert(detect_process(&detector, &event).rules == DETECT_ANONYMOUS_EXEC);
    return 0;
}
