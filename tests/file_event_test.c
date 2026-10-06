/* Run: gcc -Wall -Wextra -Werror tests/file_event_test.c -lbpf -lelf -lz -o /tmp/file-event-test && /tmp/file-event-test */
#define main file_loader_main
#include "../agent/loader/file_events.c"
#undef main
#include <assert.h>
#include <unistd.h>
#include <string.h>

int main(void)
{
    struct file_event event = { .type = DIR_CREATE, .mode = 0755 };
    assert(file_event_handler(NULL, &event, sizeof(event) - 1) == -EINVAL);
    FILE *output = tmpfile();
    assert(output);
    int saved = dup(fileno(stdout));
    assert(saved >= 0);
    fflush(stdout);
    assert(dup2(fileno(output), fileno(stdout)) >= 0);
    assert(file_event_handler(NULL, &event, sizeof(event)) == 0);
    event.type = FILE_CHOWN;
    event.new_uid = UINT32_MAX;
    event.new_gid = 123;
    assert(file_event_handler(NULL, &event, sizeof(event)) == 0);
    event.type = FILE_RENAME;
    event.rename_flags = 2;
    memset(event.path, 'x', sizeof(event.path)); /* Deliberately unterminated. */
    assert(file_event_handler(NULL, &event, sizeof(event)) == 0);
    memcpy(event.file_name, "bad\n\033]", 7);
    assert(file_event_handler(NULL, &event, sizeof(event)) == 0);
    struct detector detector = {0};
    struct enrichment_cache enrichment = {0};
    struct file_event_context context = {
        .detector = &detector,
        .enrichment = &enrichment,
    };
    event = (struct file_event){
        .type = FILE_CREATE, .timestamp = 100, .pid = 10, .tgid = 10,
        .process_start_ns = 50, .mode = 0100755,
    };
    strcpy(event.path, "/etc/systemd/system");
    strcpy(event.file_name, "unexpected.service");
    assert(file_event_handler(&context, &event, sizeof(event)) == 0);
    struct process_event executed = {
        .type = PROCESS_EXEC, .timestamp = 300, .pid = 66, .tgid = 66,
        .process_start_ns = 600, .executable_inode = 777, .executable_dev = 44,
    };
    assert(!detect_process(&detector, &executed).rules);
    event = (struct file_event){
        .type = FILE_WRITE, .timestamp = 200, .pid = 10, .tgid = 10,
        .process_start_ns = 50, .inode = 777, .dev = 44,
    };
    strcpy(event.path, "/tmp/staged-executable");
    assert(file_event_handler(&context, &event, sizeof(event)) == 0);
    fflush(stdout);
    rewind(output);
    char text[20000];
    size_t n = fread(text, 1, sizeof(text) - 1, output);
    text[n] = '\0';
    assert(strstr(text, "bad\\x0a\\x1b\\x5d"));
    assert(!strchr(text, '\033'));
    assert(strstr(text, "MKDIR ATTEMPT"));
    assert(strstr(text, "SOURCE=[file] OUTCOME=[attempt]"));
    assert(strstr(text, "NEW_UID=[unchanged] NEW_GID=[123]"));
    assert(strstr(text, "RENAME_FLAGS=[0x2]"));
    assert(strstr(text, "ALERT RULE=[EXECUTABLE_FILE_CHANGE_ATTEMPT]"));
    assert(strstr(text, "ALERT RULE=[PERSISTENCE_FILE_CHANGE_ATTEMPT]"));
    assert(strstr(text, "EVIDENCE_OUTCOME=[attempt]"));
    assert(strstr(text, "ALERT RULE=[FILE_CHANGE_THEN_EXEC]"));
    assert(strstr(text, "FILE_TGID=[10] FILE_PROCESS_START_NS=[50]"));
    assert(strstr(text, "EXEC_TGID=[66] EXEC_PROCESS_START_NS=[600]"));
    assert(dup2(saved, fileno(stdout)) >= 0);
    close(saved);
    fclose(output);
    return 0;
}
