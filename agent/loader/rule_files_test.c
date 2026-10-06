#include "rule_files.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void write_file(const char *path, const void *data, size_t size,
                       mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0 && write(fd, data, size) == (ssize_t)size);
    assert(close(fd) == 0);
}

int main(void)
{
    char directory[] = "/tmp/gateguardian-rule-files-XXXXXX";
    char key_path[256], state_path[256], lock_path[256];
    uint8_t expected[GG_PUBLIC_KEY_SIZE], actual[GG_PUBLIC_KEY_SIZE];
    uint64_t revision = 99;
    assert(mkdtemp(directory));
    assert(snprintf(key_path, sizeof(key_path), "%s/key", directory) > 0);
    assert(snprintf(state_path, sizeof(state_path), "%s/revision", directory) > 0);
    assert(snprintf(lock_path, sizeof(lock_path), "%s/.revision.lock", directory) > 0);
    memset(expected, 0x5a, sizeof(expected));
    write_file(key_path, expected, sizeof(expected), 0600);
    assert(gg_rule_key_load(key_path, actual) == 0);
    assert(memcmp(expected, actual, sizeof(expected)) == 0);
    assert(chmod(key_path, 0666) == 0);
    assert(gg_rule_key_load(key_path, actual) != 0);

    assert(gg_rule_revision_load(state_path, &revision) == 0 && revision == 0);
    assert(gg_rule_revision_commit(state_path, 7) == 0);
    assert(gg_rule_revision_load(state_path, &revision) == 0 && revision == 7);
    assert(gg_rule_revision_commit(state_path, 6) != 0);
    assert(gg_rule_revision_commit(state_path, 8) == 0);
    assert(gg_rule_revision_load(state_path, &revision) == 0 && revision == 8);

    pid_t high = fork();
    assert(high >= 0);
    if (!high)
        _exit(gg_rule_revision_commit(state_path, 100) ? 1 : 0);
    pid_t low = fork();
    assert(low >= 0);
    if (!low)
        _exit(gg_rule_revision_commit(state_path, 50) ? 1 : 0);
    int high_status, low_status;
    assert(waitpid(high, &high_status, 0) == high);
    assert(waitpid(low, &low_status, 0) == low);
    assert(WIFEXITED(high_status) && WEXITSTATUS(high_status) == 0);
    assert(WIFEXITED(low_status));
    assert(gg_rule_revision_load(state_path, &revision) == 0 && revision == 100);
    assert(chmod(state_path, 0666) == 0);
    assert(gg_rule_revision_load(state_path, &revision) != 0);
    assert(chmod(state_path, 0600) == 0);
    write_file(state_path, "invalid\n", 8, 0600);
    assert(gg_rule_revision_load(state_path, &revision) != 0);

    assert(unlink(key_path) == 0 && unlink(state_path) == 0 &&
           unlink(lock_path) == 0);
    assert(rmdir(directory) == 0);
    puts("PASS: trusted rule key and persistent revision state");
    return 0;
}
