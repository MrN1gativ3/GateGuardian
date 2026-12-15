#include "../include/events.h"
#include "output.h"
#include "file_events.h"
#include "network_events.h"
#include "normalize.h"
#include "enrichment.h"
#include "alerts.h"
#include "rule_files.h"
#include "link_health.h"
#include "../rules/rule_runtime.h"
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/personality.h>

/* One collector thread owns this bounded state; rules never send signals or
 * change kernel policy. Alerts stay beside the original telemetry on stdout. */
static struct gg_rule_runtime rules = {.image_fd = -1};
static struct enrichment_cache enrichment;
static struct file_event_context file_context = {
    .rules = &rules,
    .enrichment = &enrichment,
    .alerts_only = 0,
};
static struct network_event_context network_context = {
    .rules = &rules,
    .enrichment = &enrichment,
    .alerts_only = 0,
};
static bool emit_events = true;

/* Signal handlers only set a flag; cleanup runs in the normal execution path. */
static volatile sig_atomic_t stopping;

static void stop(int sig)
{
    (void)sig;
    stopping = 1;
}

/* Preserve argument boundaries, including empty arguments and embedded spaces.
 * A truncated final argument has a separate label so rules cannot treat it as
 * a complete value. Every search stays inside the advertised valid byte range. */
static void print_arguments(const struct process_event *event)
{
    size_t offset = 0;
    uint32_t index = 0;

    while (offset < event->args_size && index < event->argc) {
        const char *argument = event->args + offset;
        size_t remaining = event->args_size - offset;
        const char *end = memchr(argument, '\0', remaining);
        char label[32];

        if (!end) {
            print_text_field("ARGV_PARTIAL", argument, remaining);
            break;
        }
        snprintf(label, sizeof(label), "ARGV%u", index);
        print_text_field(label, argument, (size_t)(end - argument));
        offset += (size_t)(end - argument) + 1;
        index++;
    }
}

/* Requested permissions can differ from final VMA flags (personality, platform
 * rules, and later changes). Report the request and result without inventing an
 * old permission state or claiming that the mapped bytes have executed. */
static int memory_event_handler(struct gg_rule_runtime *runtime,
                                const struct process_memory_event *event)
{
    struct normalized_event normalized;
    if (normalize_memory_event(event, &normalized)) {
        fprintf(stderr, "Invalid memory event type: %u\n", event->type);
        return -EINVAL;
    }
    if (!emit_events) {
        const struct process_identity *identity = enrichment_lookup(
            &enrichment, &normalized);
        struct gg_process_context process = {0};
        enrichment_rule_context(&enrichment, identity, &process);
        return runtime ? gg_rule_runtime_observe_memory(
            runtime, event, &process, emit_rule_match, runtime) : 0;
    }
    const char *name;
    switch (event->type) {
    case PROCESS_MMAP:
        name = "MMAP";
        break;
    case PROCESS_MPROTECT:
        name = "MPROTECT";
        break;
    case PROCESS_PKEY_MPROTECT:
        name = "PKEY_MPROTECT";
        break;
    case PROCESS_MUNMAP:
        name = "MUNMAP";
        break;
    default:
        fprintf(stderr, "Invalid memory event type: %u\n", event->type);
        return -EINVAL;
    }

    unsigned int requested_exec = !!(event->requested_prot & PROT_EXEC);
    unsigned int requested_wx = (event->requested_prot & (PROT_WRITE | PROT_EXEC)) ==
                                (PROT_WRITE | PROT_EXEC);
    printf("%s MONOTONIC_NS=[%" PRIu64 "] PID=[%u] TGID=[%u] UID=[%u] GID=[%u] "
           "CAPTURE_ERRORS=[%u] PHASE=[completed] SYSCALL_STARTED_NS=[%" PRIu64 "] "
           "SYSCALL_RET=[%" PRId64 "] RESULT=[%s] "
           "ADDRESS_ARG=[0x%" PRIx64 "] LENGTH_ARG=[%" PRIu64 "] "
           "PROT_ARG=[0x%" PRIx64 "] REQUESTED_EXEC=[%u] REQUESTED_WX=[%u] "
           "PERSONALITY=[0x%x] READ_IMPLIES_EXEC=[%u]",
           name, event->timestamp, event->pid, event->tgid, event->uid, event->gid,
           event->capture_errors, event->syscall_started_ns, event->syscall_ret,
           event->syscall_ret < 0 ? "error" : "success",
           event->address, event->length, event->requested_prot, requested_exec, requested_wx,
           event->personality, !!(event->personality & READ_IMPLIES_EXEC));
    print_text_field("COMM", event->comm, sizeof(event->comm));

    if (event->syscall_ret < 0)
        printf(" ERRNO=[%" PRIu64 "]", (uint64_t)(-(event->syscall_ret + 1)) + 1);
    if (event->type == PROCESS_MMAP) {
        printf(" MMAP_FLAGS=[0x%" PRIx64 "] FD_ARG=[%" PRId32 "] "
               "FD_IGNORED=[%u] OFFSET_ARG=[%" PRIu64 "]",
               event->mmap_flags, event->mmap_fd, !!(event->mmap_flags & MAP_ANONYMOUS),
               event->mmap_offset);
        if (event->syscall_ret >= 0)
            printf(" MAPPED_ADDR=[0x%" PRIx64 "]", (uint64_t)event->syscall_ret);
    } else if (event->type == PROCESS_PKEY_MPROTECT) {
        printf(" PKEY_ARG=[%" PRId32 "]", event->pkey);
    }

    /* Indicators refer only to successful explicit permission requests. */
    if (event->syscall_ret >= 0 && requested_wx)
        printf(" INDICATOR=[requested-writable-executable-memory]");
    else if (event->syscall_ret >= 0 && requested_exec)
        printf(" INDICATOR=[requested-executable-memory]");
    printf(" PROCESS_START_NS=[%" PRIu64 "] SOURCE=[%s] OUTCOME=[%s]",
           normalized.process_start_ns, event_source_name(normalized.source),
           event_outcome_name(normalized.outcome));
    const struct process_identity *identity =
        print_enrichment(&enrichment, &normalized);
    struct gg_process_context process = {0};
    enrichment_rule_context(&enrichment, identity, &process);
    putchar('\n');
    if (runtime) {
        int rule_result = gg_rule_runtime_observe_memory(
            runtime, event, &process, emit_rule_match, runtime);
        if (rule_result < 0)
            return rule_result;
    }
    return ferror(stdout) ? -EIO : 0;
}

static int process_event_handler(void *ctx, void *data, size_t len)
{
    struct gg_rule_runtime *runtime = ctx;
    if (stopping)
        return -EINTR;
    /* The two exact record sizes distinguish compact memory from lifecycle data.
     * Both definitions are shared with BPF; reject every other layout. */
    _Static_assert(sizeof(struct process_memory_event) != sizeof(struct process_event),
                   "process record sizes must be distinct");
    if (len == sizeof(struct process_memory_event))
        return memory_event_handler(runtime, data);
    if (len != sizeof(struct process_event)) {
        fprintf(stderr, "Invalid process record size: %zu\n", len);
        return -EINVAL;
    }
    /* Validate the shared layout before accessing any record fields. */
    const struct process_event *event = data;
    if (event->args_size > sizeof(event->args)) {
        fprintf(stderr, "Invalid argument capture size: %u\n", event->args_size);
        return -EINVAL;
    }
    struct normalized_event normalized;
    if (normalize_process_event(event, &normalized)) {
        fprintf(stderr, "Invalid process event type: %u\n", event->type);
        return -EINVAL;
    }
    enrichment_observe_process(&enrichment, event);
    if (!emit_events) {
        const struct process_identity *identity = enrichment_lookup(
            &enrichment, &normalized);
        struct gg_process_context process = {0};
        enrichment_rule_context(&enrichment, identity, &process);
        return runtime ? gg_rule_runtime_observe_process(
            runtime, event, &process, emit_rule_match, runtime) : 0;
    }
    const char *names[] = {"FORK", "EXEC", "EXIT", "EXEC_BLOCKED", "PTRACE", "PROCESS_VM_WRITEV"};
    const char *name = event->type < sizeof(names) / sizeof(names[0]) ? names[event->type] : "UNKNOWN";
    printf("%s MONOTONIC_NS=[%" PRIu64 "] "
           "PID=[%u] TGID=[%u] PPID=[%u] PARENT_START_NS=[%" PRIu64 "] "
           "UID=[%u] GID=[%u] EUID=[%u] EGID=[%u] "
           "CREATOR_PID=[%u] CREATOR_TGID=[%u] OLD_PID=[%u] CAPTURE_ERRORS=[%u]",
           name, event->timestamp, event->pid, event->tgid, event->ppid,
           event->parent_start_ns,
           event->uid, event->gid, event->euid, event->egid,
           event->creator_pid, event->creator_tgid, event->old_pid, event->capture_errors);

    print_text_field("COMM", event->comm, sizeof(event->comm));
    print_text_field("PARENT_COMM", event->parent_comm, sizeof(event->parent_comm));
    print_text_field("FILE", event->filename, sizeof(event->filename));

    if (event->type == PROCESS_EXEC || event->type == PROCESS_EXEC_BLOCKED) {
        printf(" EXE_INODE=[%" PRIu64 "] EXE_DEV=[%" PRIu64 "] "
               "EXE_FS_MAGIC=[0x%" PRIx64 "] EXE_NLINK=[%u] EXEC_FLAGS=[0x%x]",
               event->executable_inode, event->executable_dev,
               event->executable_fs_magic, event->executable_nlink, event->exec_flags);
        print_text_field("EXE_NAME", event->executable_name, sizeof(event->executable_name));
        if (event->type == PROCESS_EXEC) {
            printf(" ARGC=[%u] ARGS_SIZE=[%u] ARGS_TRUNCATED=[%u]",
                   event->argc, event->args_size,
                   !!(event->exec_flags & PROCESS_EXEC_ARGS_TRUNCATED));
            print_arguments(event);
        } else {
            /* The kernel may deny via the memory policy or a compiled GGR
             * rule. The event ABI does not yet carry the exact source. */
            printf(" POLICY=[execution-policy] POLICY_RET=[%d]", event->policy_ret);
        }

        /* Properties are useful for correlation; they are not malware verdicts. */
        if (!(event->capture_errors & PROCESS_EXECUTABLE_ERROR) &&
            (event->exec_flags & (PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED)) ==
            (PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED))
            printf(" INDICATOR=[anonymous-memory-exec]");
        else if (!(event->capture_errors & PROCESS_EXECUTABLE_ERROR) &&
                 (event->exec_flags & PROCESS_EXEC_UNLINKED))
            printf(" INDICATOR=[unlinked-exec]");
    }

    if (event->type == PROCESS_PTRACE || event->type == PROCESS_VM_WRITE) {
        printf(" PHASE=[completed] SYSCALL_STARTED_NS=[%" PRIu64 "] "
               "TARGET_PID_ARG=[%" PRId32 "] TARGET_PID_VALID=[%u] "
               "SYSCALL_RET=[%" PRId64 "] RESULT=[%s]",
               event->syscall_started_ns, event->target_pid_arg, event->target_pid_valid,
               event->syscall_ret, event->syscall_ret < 0 ? "error" : "success");
        if (event->syscall_ret < 0)
            printf(" ERRNO=[%" PRIu64 "]", (uint64_t)(-(event->syscall_ret + 1)) + 1);
        if (event->type == PROCESS_PTRACE) {
            printf(" PTRACE_REQUEST=[%" PRIu64 "]", event->ptrace_request);
        } else {
            printf(" LOCAL_IOV_COUNT=[%" PRIu64 "] REMOTE_IOV_COUNT=[%" PRIu64 "] "
                   "SYSCALL_FLAGS=[0x%" PRIx64 "]",
                   event->local_iov_count, event->remote_iov_count, event->syscall_flags);
            if (event->syscall_ret >= 0)
                printf(" BYTES_WRITTEN=[%" PRId64 "]", event->syscall_ret);
        }
    }

    /* Kernel exit_code uses wait-status encoding, not a plain exit number. */
    if (event->type == PROCESS_EXIT) {
        printf(" RAW_EXIT_STATUS=[%u]", event->exit_code);
        if (WIFEXITED(event->exit_code))
            printf(" EXIT_CODE=[%d]", WEXITSTATUS(event->exit_code));
        else if (WIFSIGNALED(event->exit_code))
            printf(" EXIT_SIGNAL=[%d]", WTERMSIG(event->exit_code));
    }
    printf(" PROCESS_START_NS=[%" PRIu64 "] SOURCE=[%s] OUTCOME=[%s]",
           normalized.process_start_ns, event_source_name(normalized.source),
           event_outcome_name(normalized.outcome));
    const struct process_identity *identity =
        enrichment_lookup(&enrichment, &normalized);
    struct gg_process_context process = {0};
    enrichment_rule_context(&enrichment, identity, &process);
    putchar('\n');
    if (runtime) {
        int rule_result = gg_rule_runtime_observe_process(
            runtime, event, &process, emit_rule_match, runtime);
        if (rule_result < 0)
            return rule_result;
    }
    return ferror(stdout) ? -EIO : 0;
}

/* Per-CPU maps return one value per possible CPU, including offline CPUs. */
static int report_stats(int fd, uint64_t *values, int cpus)
{
    uint64_t totals[PROCESS_STAT_COUNT] = {0};
    for (uint32_t key = 0; key < PROCESS_STAT_COUNT; key++) {
        if (bpf_map_lookup_elem(fd, &key, values)) {
            perror("Read process statistics");
            return -1;
        }
        for (int i = 0; i < cpus; i++)
            totals[key] += values[i];
    }
    fprintf(stderr, "Process telemetry totals: buffer_full=%" PRIu64
            " capture_failures=%" PRIu64 " policy_blocked=%" PRIu64
            " policy_read_failures=%" PRIu64 " syscall_tracking_failures=%" PRIu64
            " syscall_unmatched_exits=%" PRIu64 "\n",
            totals[PROCESS_STAT_BUFFER_FULL], totals[PROCESS_STAT_CAPTURE_FAILURE],
            totals[PROCESS_STAT_POLICY_BLOCKED], totals[PROCESS_STAT_POLICY_READ_FAILURE],
            totals[PROCESS_STAT_SYSCALL_TRACKING_FAILURE], totals[PROCESS_STAT_SYSCALL_UNMATCHED_EXIT]);
    fprintf(stderr, "Detection totals: emitted=%" PRIu64 " suppressed=%" PRIu64
            " skipped=%" PRIu64 " unavailable=%" PRIu64
            " evaluation_errors=%" PRIu64 " sequence_expired=%" PRIu64
            " sequence_invalidated=%" PRIu64 " sequence_evicted=%" PRIu64
            " search_limited=%" PRIu64 "\n",
            rules.engine.totals.emitted, rules.engine.totals.suppressed,
            rules.engine.totals.skipped, rules.engine.totals.unavailable,
            rules.engine.totals.evaluation_errors,
            rules.engine.totals.sequence_expired,
            rules.engine.totals.sequence_invalidated,
            rules.engine.totals.sequence_evicted,
            rules.engine.totals.sequence_search_limited);
    return 0;
}

static void report_correlation_evictions(void)
{
    if (!rules.image)
        return;
    const struct gg_compiled_rule *compiled =
        (const void *)((const uint8_t *)rules.image + rules.image->rules_offset);
    for (size_t i = 0; i < gg_rule_image_rule_count(rules.image); i++) {
        for (size_t stage = 0; stage < compiled[i].step_count; stage++) {
            uint64_t evictions = rules.engine.sequence_evictions_by_stage[i][stage];
            if (evictions)
                fprintf(stderr, "Correlation eviction: rule=%.*s stage=%zu count=%" PRIu64 "\n",
                        (int)compiled[i].metadata_id_size,
                        (const char *)rules.image + compiled[i].metadata_id_offset,
                        stage + 1, evictions);
        }
    }
}

static int report_file_stats(int fd, uint64_t *values, int cpus)
{
    uint64_t totals[FILE_STAT_COUNT] = {0};
    for (uint32_t key = 0; key < FILE_STAT_COUNT; key++) {
        if (bpf_map_lookup_elem(fd, &key, values)) {
            perror("Read file statistics");
            return -1;
        }
        for (int i = 0; i < cpus; i++)
            totals[key] += values[i];
    }
    fprintf(stderr, "File telemetry totals: buffer_full=%" PRIu64 " capture_failures=%" PRIu64 "\n",
            totals[FILE_STAT_BUFFER_FULL], totals[FILE_STAT_CAPTURE_FAILURE]);
    return 0;
}

static int report_network_stats(int fd, uint64_t *values, int cpus)
{
    uint64_t totals[NETWORK_STAT_COUNT] = {0};
    for (uint32_t key = 0; key < NETWORK_STAT_COUNT; key++) {
        if (bpf_map_lookup_elem(fd, &key, values)) {
            perror("Read network statistics");
            return -1;
        }
        for (int i = 0; i < cpus; i++)
            totals[key] += values[i];
    }
    fprintf(stderr, "Network telemetry totals: buffer_full=%" PRIu64
            " capture_failures=%" PRIu64 " tracking_failures=%" PRIu64
            " unmatched_exits=%" PRIu64 " unsupported_family=%" PRIu64 "\n",
            totals[NETWORK_STAT_BUFFER_FULL], totals[NETWORK_STAT_CAPTURE_FAILURE],
            totals[NETWORK_STAT_TRACKING_FAILURE], totals[NETWORK_STAT_UNMATCHED_EXIT],
            totals[NETWORK_STAT_UNSUPPORTED_FAMILY]);
    return 0;
}

static void report_enrichment_stats(void)
{
    fprintf(stderr, "Enrichment totals: hits=%" PRIu64 " misses=%" PRIu64
            " updates=%" PRIu64 " evictions=%" PRIu64 " stale=%" PRIu64
            " truncations=%" PRIu64 " proc_attempts=%" PRIu64
            " proc_loaded=%" PRIu64 " proc_rejected=%" PRIu64 "\n",
            enrichment.hits, enrichment.misses, enrichment.updates,
            enrichment.evictions, enrichment.stale_events, enrichment.truncations,
            enrichment.proc_attempts, enrichment.proc_loaded,
            enrichment.proc_rejected);
}

/* Each sensor owns its object and attachments. Both rings share one poll loop. */
struct sensor {
    struct bpf_object *object;
    struct bpf_link *links[32];
    struct gg_link_identity identities[32];
    size_t attached;
    int stats_fd;
};

enum sensor_kind {
    SENSOR_FILE,
    SENSOR_PROCESS,
    SENSOR_NETWORK,
};

static void close_sensor(struct sensor *sensor)
{
    while (sensor->attached)
        bpf_link__destroy(sensor->links[--sensor->attached]);
    bpf_object__close(sensor->object);
}

static int check_sensor_links(const struct sensor *sensor, const char *name)
{
    for (size_t index = 0; index < sensor->attached; index++) {
        struct bpf_link_info info = {0};
        uint32_t size = sizeof(info);
        int fd = bpf_link__fd(sensor->links[index]);
        int error = fd < 0 ? fd : bpf_link_get_info_by_fd(fd, &info, &size);
        struct gg_link_identity current = {
            .link_id = info.id,
            .program_id = info.prog_id,
        };
        if (error || !gg_link_identity_matches(&sensor->identities[index],
                                               &current)) {
            fprintf(stderr,
                    "Sensor integrity failure: sensor=%s link=%zu "
                    "expected_link=%u expected_program=%u "
                    "observed_link=%u observed_program=%u error=%d\n",
                    name, index, sensor->identities[index].link_id,
                    sensor->identities[index].program_id, current.link_id,
                    current.program_id, error);
            return -1;
        }
    }
    return 0;
}

static int open_sensor(struct sensor *sensor, const char *path, enum sensor_kind kind,
                       uint32_t block_memory_exec,
                       const struct gg_exec_policy_rule *exec_policies,
                       size_t exec_policy_count, struct ring_buffer **rings)
{
    sensor->object = bpf_object__open_file(path, NULL);
    if (!sensor->object) {
        fprintf(stderr, "Cannot open %s\n", path);
        return -1;
    }
    if (kind == SENSOR_PROCESS) {
        struct bpf_program *policy = bpf_object__find_program_by_name(sensor->object, "enforce_exec_policy");
        if (!policy || bpf_program__set_autoload(
                policy, block_memory_exec != 0 || exec_policy_count != 0)) {
            fprintf(stderr, "Cannot configure execution policy program\n");
            return -1;
        }
    }
    if (bpf_object__load(sensor->object)) {
        fprintf(stderr, "Cannot load %s\n", path);
        return -1;
    }
    uint32_t key = 0;
    if (kind == SENSOR_FILE || block_memory_exec || exec_policy_count) {
        const char *map = kind == SENSOR_FILE ? "ignoredTgid" : "execPolicy";
        uint32_t value = kind == SENSOR_FILE ? (uint32_t)getpid() : block_memory_exec;
        int fd = bpf_object__find_map_fd_by_name(sensor->object, map);
        if (fd < 0 || bpf_map_update_elem(fd, &key, &value, BPF_ANY)) {
            fprintf(stderr, "Cannot configure %s\n", map);
            return -1;
        }
        if (kind == SENSOR_PROCESS && bpf_map_freeze(fd)) {
            fprintf(stderr, "Cannot freeze %s\n", map);
            return -1;
        }
    }
    if (kind == SENSOR_PROCESS && exec_policy_count) {
        int rules_fd = bpf_object__find_map_fd_by_name(sensor->object,
                                                       "ggrExecPolicies");
        int count_fd = bpf_object__find_map_fd_by_name(sensor->object,
                                                       "ggrExecPolicyCount");
        int scratch_fd = bpf_object__find_map_fd_by_name(sensor->object,
                                                         "ggrExecPolicyScratch");
        uint32_t count = (uint32_t)exec_policy_count;
        if (rules_fd < 0 || count_fd < 0 || scratch_fd < 0 ||
            exec_policy_count > GG_EXEC_POLICY_MAX_RULES) {
            fprintf(stderr, "Cannot configure GGR execution policy maps\n");
            return -1;
        }
        for (uint32_t index = 0; index < count; index++) {
            if (bpf_map_update_elem(rules_fd, &index, &exec_policies[index],
                                    BPF_ANY)) {
                fprintf(stderr, "Cannot load GGR execution policy rule %u\n",
                        index);
                return -1;
            }
        }
        if (bpf_map_update_elem(count_fd, &key, &count, BPF_ANY)) {
            fprintf(stderr, "Cannot activate GGR execution policies\n");
            return -1;
        }
        if (bpf_map_freeze(rules_fd) || bpf_map_freeze(count_fd) ||
            bpf_map_freeze(scratch_fd)) {
            fprintf(stderr, "Cannot freeze GGR execution policy maps\n");
            return -1;
        }
    }
    const char *event_maps[] = {"fileEventsV2", "processEventsBuffer", "networkEventsBuffer"};
    const char *stat_maps[] = {"fileStats", "processStats", "networkStats"};
    ring_buffer_sample_fn callbacks[] = {
        file_event_handler, process_event_handler, network_event_handler,
    };
    int events_fd = bpf_object__find_map_fd_by_name(sensor->object, event_maps[kind]);
    sensor->stats_fd = bpf_object__find_map_fd_by_name(sensor->object, stat_maps[kind]);
    if (events_fd < 0 || sensor->stats_fd < 0) {
        fprintf(stderr, "Missing maps in %s\n", path);
        return -1;
    }
    ring_buffer_sample_fn callback = callbacks[kind];
    void *context = kind == SENSOR_PROCESS ? (void *)&rules :
                    kind == SENSOR_NETWORK ? (void *)&network_context : (void *)&file_context;
    if (!*rings) {
        *rings = ring_buffer__new(events_fd, callback, context, NULL);
        if (!*rings)
            return -1;
    } else if (ring_buffer__add(*rings, events_fd, callback, context)) {
        return -1;
    }
    struct bpf_program *program;
    bpf_object__for_each_program(program, sensor->object) {
        if (!bpf_program__autoload(program))
            continue;
        if (sensor->attached == sizeof(sensor->links) / sizeof(sensor->links[0])) {
            fprintf(stderr, "Too many programs in %s\n", path);
            return -1;
        }
        struct bpf_link *link = bpf_program__attach(program);
        if (!link) {
            fprintf(stderr, "Cannot attach %s\n", bpf_program__name(program));
            return -1;
        }
        struct bpf_link_info info = {0};
        uint32_t size = sizeof(info);
        int fd = bpf_link__fd(link);
        if (fd < 0 || bpf_link_get_info_by_fd(fd, &info, &size) ||
            !info.id || !info.prog_id) {
            fprintf(stderr, "Cannot identify attached program %s\n",
                    bpf_program__name(program));
            bpf_link__destroy(link);
            return -1;
        }
        sensor->links[sensor->attached] = link;
        sensor->identities[sensor->attached] = (struct gg_link_identity){
            .link_id = info.id,
            .program_id = info.prog_id,
        };
        sensor->attached++;
    }
    return 0;
}

static const char *default_object(enum sensor_kind kind)
{
    static const char *root_paths[] = {
        "agent/bpf/file.bpf.o", "agent/bpf/process.bpf.o", "agent/bpf/network.bpf.o",
    };
    static const char *loader_paths[] = {
        "../bpf/file.bpf.o", "../bpf/process.bpf.o", "../bpf/network.bpf.o",
    };
    const char *path = root_paths[kind];
    if (access(path, F_OK) != 0 && errno == ENOENT)
        return loader_paths[kind];
    return path;
}

static void usage(const char *program)
{
    fprintf(stderr, "Usage: %s [--file-only | --process-only | --network-only | --process-network-only] "
            "[--block-memory-exec] [--alerts-only] [--file-object PATH] [--process-object PATH] "
            "[--network-object PATH] [--rule-pack PATH --rule-public-key PATH "
            "--rule-revision-state PATH]\n", program);
}

int main(int argc, char **argv)
{
    bool files = true, processes = true, network = true;
    bool selected_mode = false;
    uint32_t block_memory_exec = 0;
    int rule_pack_fd = -1;
    const char *file_path = NULL, *process_path = NULL, *network_path = NULL;
    const char *rule_pack_path = NULL, *rule_key_path = NULL;
    const char *rule_state_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "--block-memory-exec")) {
            block_memory_exec = 1;
        } else if (!strcmp(argv[i], "--alerts-only")) {
            emit_events = false;
            file_context.alerts_only = 1;
            network_context.alerts_only = 1;
        } else if (!strcmp(argv[i], "--file-only") || !strcmp(argv[i], "--process-only") ||
                   !strcmp(argv[i], "--network-only") ||
                   !strcmp(argv[i], "--process-network-only")) {
            bool process_network = !strcmp(argv[i], "--process-network-only");
            if (selected_mode)
                goto invalid_arguments;
            files = !strcmp(argv[i], "--file-only");
            processes = process_network || !strcmp(argv[i], "--process-only");
            network = process_network || !strcmp(argv[i], "--network-only");
            selected_mode = true;
        } else if (!strcmp(argv[i], "--file-object") || !strcmp(argv[i], "--process-object") ||
                   !strcmp(argv[i], "--network-object") ||
                   !strcmp(argv[i], "--rule-pack") ||
                   !strcmp(argv[i], "--rule-public-key") ||
                   !strcmp(argv[i], "--rule-revision-state")) {
            const char *option = argv[i];
            if (++i == argc || argv[i][0] == '-')
                goto invalid_arguments;
            const char **path = !strcmp(option, "--file-object") ? &file_path :
                !strcmp(option, "--process-object") ? &process_path :
                !strcmp(option, "--network-object") ? &network_path :
                !strcmp(option, "--rule-pack") ? &rule_pack_path :
                !strcmp(option, "--rule-public-key") ? &rule_key_path :
                &rule_state_path;
            if (*path)
                goto invalid_arguments;
            *path = argv[i];
        } else {
            goto invalid_arguments;
        }
    }
    if ((!processes && (block_memory_exec || process_path)) || (!files && file_path) ||
        (!network && network_path) ||
        (!!rule_pack_path + !!rule_key_path + !!rule_state_path != 0 &&
         !!rule_pack_path + !!rule_key_path + !!rule_state_path != 3))
        goto invalid_arguments;

    int result = 1;
    struct sensor file_sensor = {0}, process_sensor = {0}, network_sensor = {0};
    struct ring_buffer *rings = NULL;
    int cpus = libbpf_num_possible_cpus();
    uint64_t *values = cpus > 0 ? calloc((size_t)cpus, sizeof(*values)) : NULL;
    if (!values) {
        fprintf(stderr, "Cannot allocate per-CPU statistics buffer\n");
        goto cleanup;
    }
    struct sigaction action = {.sa_handler = stop};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL)) {
        perror("Install signal handlers");
        goto cleanup;
    }
    if (enrichment_enable_proc(&enrichment)) {
        fprintf(stderr, "Cannot enable process identity bootstrap\n");
        goto cleanup;
    }
    struct gg_diagnostics rule_diagnostics = {0};
    uint8_t rule_public_key[GG_PUBLIC_KEY_SIZE];
    uint64_t minimum_revision = 0;
    int rule_result = 0;
    if (rule_pack_path) {
        rule_pack_fd = open(rule_pack_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (rule_pack_fd < 0 ||
            gg_rule_key_load(rule_key_path, rule_public_key) ||
            gg_rule_revision_load(rule_state_path, &minimum_revision)) {
            fprintf(stderr, "Cannot open trusted rule-pack inputs\n");
            goto cleanup;
        }
        rule_result = gg_rule_runtime_init_verified(
            &rules, rule_pack_fd, rule_public_key, minimum_revision,
            &rule_diagnostics);
        close(rule_pack_fd);
        rule_pack_fd = -1;
    }
    if (rule_result) {
        fprintf(stderr, "Cannot activate signed rules\n");
        for (size_t i = 0; i < rule_diagnostics.count; i++)
            fprintf(stderr, "rules:%u:%u: %s\n",
                    rule_diagnostics.items[i].location.line,
                    rule_diagnostics.items[i].location.column,
                    rule_diagnostics.items[i].message);
        goto cleanup;
    }
    if (!files)
        fprintf(stderr, "GateGuardian file monitor: disabled by configuration\n");
    const struct gg_exec_policy_rule *exec_policies = NULL;
    size_t exec_policy_count = gg_rule_image_exec_policies(
        rules.image, &exec_policies);
    if (exec_policy_count && !processes) {
        fprintf(stderr, "Cannot activate process block rules without the process sensor\n");
        goto cleanup;
    }
    fprintf(stderr, "GateGuardian rules: active=%zu source=%s revision=%" PRIu64 "\n",
            gg_rule_image_rule_count(rules.image),
            rule_pack_path ? rule_pack_path : "none",
            rules.revision);
    /* Keep interactive logs immediate; batch writes to files and pipes so
     * high event rates do not force a stdio flush for every record. */
    setvbuf(stdout, NULL, isatty(STDOUT_FILENO) ? _IOLBF : _IOFBF, 0);
    /* Configure maps and readers before attachment; any failure rolls back both sensors. */
    if (processes && open_sensor(&process_sensor,
                                 process_path ? process_path : default_object(SENSOR_PROCESS),
                                 SENSOR_PROCESS, block_memory_exec,
                                 exec_policies, exec_policy_count, &rings))
        goto cleanup;
    if (network && open_sensor(&network_sensor,
                               network_path ? network_path : default_object(SENSOR_NETWORK),
                               SENSOR_NETWORK, 0, NULL, 0, &rings))
        goto cleanup;
    if (files && open_sensor(&file_sensor,
                             file_path ? file_path : default_object(SENSOR_FILE),
                             SENSOR_FILE, 0, NULL, 0, &rings))
        goto cleanup;
    if (rule_pack_path && gg_rule_revision_commit(rule_state_path,
                                                   rules.revision)) {
        fprintf(stderr, "Cannot persist activated rule-pack revision\n");
        goto cleanup;
    }
    fprintf(stderr, "GateGuardian active policy: revision=%" PRIu64 " hash=", rules.revision);
    if (rule_pack_path)
        for (size_t i = 0; i < sizeof(rules.source_hash); i++)
            fprintf(stderr, "%02x", rules.source_hash[i]);
    fputc('\n', stderr);
    if (processes) {
        if (block_memory_exec || exec_policy_count)
            fprintf(stderr,
                    "GateGuardian process monitor: policy=blocking memory_exec=%s ggr_rules=%zu\n",
                    block_memory_exec ? "on" : "off", exec_policy_count);
        else
            fprintf(stderr, "GateGuardian process monitor: policy=monitor-only\n");
    }
    if (files)
        fprintf(stderr, "GateGuardian file monitor: attempts/checks, not completed operations\n");
    if (network)
        fprintf(stderr, "GateGuardian network monitor: completed IPv4/IPv6 connect, bind, accept\n");
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
        perror("Read monotonic clock");
        goto cleanup;
    }
    time_t last_report = now.tv_sec;
    result = 0;
    while (!stopping) {
        int error = ring_buffer__poll(rings, 100);
        if (error == -EINTR)
            continue;
        if (error < 0) {
            fprintf(stderr, "Ring buffer poll failed: %d\n", error);
            result = 1;
            break;
        }
        if (fflush(stdout) == EOF) {
            perror("Flush collector output");
            result = 1;
            break;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now)) {
            perror("Read monotonic clock");
            result = 1;
            break;
        }
        if (now.tv_sec - last_report >= 5) {
            if ((files && check_sensor_links(&file_sensor, "file")) ||
                (processes && check_sensor_links(&process_sensor, "process")) ||
                (network && check_sensor_links(&network_sensor, "network")) ||
                (files && report_file_stats(file_sensor.stats_fd, values, cpus)) ||
                (processes && report_stats(process_sensor.stats_fd, values, cpus)) ||
                (network && report_network_stats(network_sensor.stats_fd, values, cpus))) {
                result = 1;
                break;
            }
            report_enrichment_stats();
            last_report = now.tv_sec;
        }
    }
    if (files && report_file_stats(file_sensor.stats_fd, values, cpus))
        result = 1;
    if (processes && report_stats(process_sensor.stats_fd, values, cpus))
        result = 1;
    if (network && report_network_stats(network_sensor.stats_fd, values, cpus))
        result = 1;
    report_correlation_evictions();
    report_enrichment_stats();
cleanup:
    if (rule_pack_fd >= 0)
        close(rule_pack_fd);
    ring_buffer__free(rings);
    close_sensor(&file_sensor);
    close_sensor(&process_sensor);
    close_sensor(&network_sensor);
    free(values);
    gg_rule_runtime_destroy(&rules);
    return result;
invalid_arguments:
    usage(argv[0]);
    return 1;
}
