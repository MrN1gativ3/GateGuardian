#include "../agent/loader/enrichment.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t self_start_ticks(void)
{
    char record[4096];
    FILE *stat_file = fopen("/proc/self/stat", "re");
    assert(stat_file && fgets(record, sizeof(record), stat_file));
    fclose(stat_file);

    char *cursor = strrchr(record, ')');
    assert(cursor && cursor[1] == ' ' && cursor[2] && cursor[3] == ' ');
    cursor += 4;
    char *save;
    char *field = strtok_r(cursor, " \n", &save);
    for (unsigned int number = 4; number < 22; number++) {
        assert(field);
        field = strtok_r(NULL, " \n", &save);
    }
    assert(field);
    return strtoull(field, NULL, 10);
}

static uint64_t monotonic_now(void)
{
    struct timespec now;
    assert(!clock_gettime(CLOCK_MONOTONIC, &now));
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

int main(void)
{
    static struct enrichment_cache cache;
    struct process_event parent = {
        .timestamp = 10, .process_start_ns = 100, .parent_start_ns = 50,
        .pid = 10, .tgid = 10, .ppid = 5, .type = PROCESS_EXEC,
        .executable_inode = 123, .executable_dev = 45,
    };
    memcpy(parent.comm, "parent", 7);
    memcpy(parent.filename, "/usr/bin/parent", 16);
    memcpy(parent.executable_name, "parent", 7);
    enrichment_observe_process(&cache, &parent);

    struct normalized_event normalized = {
        .timestamp = 11, .process_start_ns = 100, .tgid = 10,
    };
    const struct process_identity *identity = enrichment_lookup(&cache, &normalized);
    assert(identity && !strcmp(identity->executable, "/usr/bin/parent"));
    assert(identity->executable_inode == 123 && identity->parent_tgid == 5);

    struct process_event child = {
        .timestamp = 20, .process_start_ns = 200, .parent_start_ns = 100,
        .pid = 20, .tgid = 20, .ppid = 10, .type = PROCESS_FORK,
    };
    memcpy(child.comm, "child", 6);
    enrichment_observe_process(&cache, &child);
    normalized = (struct normalized_event){
        .timestamp = 21, .process_start_ns = 200, .tgid = 20,
    };
    identity = enrichment_lookup(&cache, &normalized);
    assert(identity && !strcmp(identity->executable, "/usr/bin/parent"));
    assert(identity->parent_tgid == 10 && identity->parent_start_ns == 100);
    struct gg_process_context rule_context;
    enrichment_rule_context(&cache, identity, &rule_context);
    assert(rule_context.parent_name.size == strlen("parent"));
    assert(!memcmp(rule_context.parent_name.data, "parent",
                   rule_context.parent_name.size));
    assert(rule_context.parent_path.size == strlen("/usr/bin/parent"));
    assert(!memcmp(rule_context.parent_path.data, "/usr/bin/parent",
                   rule_context.parent_path.size));

    child.type = PROCESS_EXEC;
    child.timestamp = 30;
    child.executable_inode = 456;
    memset(child.filename, 0, sizeof(child.filename));
    memcpy(child.filename, "/usr/bin/child", 15);
    enrichment_observe_process(&cache, &child);
    normalized.timestamp = 31;
    identity = enrichment_lookup(&cache, &normalized);
    assert(identity && !strcmp(identity->executable, "/usr/bin/child"));
    assert(identity->executable_inode == 456);

    normalized.timestamp = 29; /* Must not receive the future exec identity. */
    assert(!enrichment_lookup(&cache, &normalized));
    normalized.timestamp = 31;
    normalized.process_start_ns = 201; /* Same TGID, different process lifetime. */
    assert(!enrichment_lookup(&cache, &normalized));

    child.type = PROCESS_EXEC_BLOCKED;
    child.timestamp = 40;
    memset(child.filename, 0, sizeof(child.filename));
    memcpy(child.filename, "/tmp/blocked", 13);
    enrichment_observe_process(&cache, &child);
    normalized.process_start_ns = 200;
    normalized.timestamp = 41;
    identity = enrichment_lookup(&cache, &normalized);
    assert(identity && !strcmp(identity->executable, "/usr/bin/child"));

    child.type = PROCESS_EXIT;
    child.timestamp = 39;
    enrichment_observe_process(&cache, &child);
    assert(cache.stale_events == 1);
    assert(cache.hits == 4 && cache.misses == 2 && cache.updates == 4);

    /* Exercise the lazy path without BPF. /proc exposes the birth time at
     * clock-tick precision, which is the same value the fallback verifies. */
    static struct enrichment_cache proc_cache;
    assert(!enrichment_enable_proc(&proc_cache));
    assert(!(1000000000ULL % proc_cache.clock_ticks_per_second));
    normalized = (struct normalized_event){
        .timestamp = monotonic_now(),
        .process_start_ns = self_start_ticks() *
            (1000000000ULL / proc_cache.clock_ticks_per_second),
        .tgid = (uint32_t)getpid(),
    };
    /* The triggering event predates the userspace snapshot. */
    assert(!enrichment_lookup(&proc_cache, &normalized));
    normalized.timestamp = monotonic_now();
    identity = enrichment_lookup(&proc_cache, &normalized);
    assert(identity && identity->source == ENRICHMENT_SOURCE_PROC &&
           identity->executable[0]);
    assert(proc_cache.proc_attempts == 1 && proc_cache.proc_loaded == 1 &&
           proc_cache.proc_rejected == 0);

    /* A mismatched BPF birth identity must never attach to the live PID. */
    static struct enrichment_cache rejected_cache;
    assert(!enrichment_enable_proc(&rejected_cache));
    normalized.process_start_ns = 1;
    assert(!enrichment_lookup(&rejected_cache, &normalized));
    assert(rejected_cache.proc_attempts == 1 && rejected_cache.proc_loaded == 0 &&
           rejected_cache.proc_rejected == 1);
    for (int i = 0; i < 100; ++i)
        assert(!enrichment_lookup(&rejected_cache, &normalized));
    assert(rejected_cache.proc_attempts == 1);
    return 0;
}
