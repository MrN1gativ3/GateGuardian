#define _GNU_SOURCE

#include "enrichment.h"
#include "output.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct proc_stat_snapshot {
    uint64_t start_ticks;
    uint32_t parent_tgid;
    char comm[64];
};

static struct process_identity *find_identity(struct enrichment_cache *cache,
                                              uint32_t tgid, uint64_t start)
{
    for (size_t i = 0; i < ENRICHMENT_PROCESS_CAPACITY; i++) {
        struct process_identity *identity = &cache->processes[i];
        if (identity->tgid == tgid && identity->process_start_ns == start)
            return identity;
    }
    return NULL;
}

static struct process_identity *create_identity(struct enrichment_cache *cache,
                                                uint32_t tgid, uint64_t start)
{
    struct process_identity *slot = NULL;
    for (size_t i = 0; i < ENRICHMENT_PROCESS_CAPACITY; i++) {
        struct process_identity *identity = &cache->processes[i];
        if (!identity->process_start_ns) {
            slot = identity;
            break;
        }
        if (!slot || identity->last_seen_ns < slot->last_seen_ns)
            slot = identity;
    }
    if (slot->process_start_ns)
        cache->evictions++;
    memset(slot, 0, sizeof(*slot));
    slot->tgid = tgid;
    slot->process_start_ns = start;
    return slot;
}

static void copy_field(struct enrichment_cache *cache, char *destination,
                       size_t destination_size, const char *source, size_t source_size)
{
    const char *end = memchr(source, '\0', source_size);
    size_t length = end ? (size_t)(end - source) : source_size;
    if (length >= destination_size) {
        length = destination_size - 1;
        cache->truncations++;
    } else if (!end) {
        cache->truncations++;
    }
    memcpy(destination, source, length);
    destination[length] = '\0';
}

static int make_proc_path(char *path, size_t size, uint32_t tgid, const char *name)
{
    int length = snprintf(path, size, "/proc/%u/%s", tgid, name);
    return length > 0 && (size_t)length < size ? 0 : -ENAMETOOLONG;
}

/* proc files are kernel-generated, but still bound every read and reject a
 * record that changes shape instead of parsing a partial value. */
static int read_small_file(const char *path, char *buffer, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;

    size_t used = 0;
    int result = 0;
    while (used + 1 < size) {
        ssize_t count = read(fd, buffer + used, size - used - 1);
        if (count > 0) {
            used += (size_t)count;
            continue;
        }
        if (!count)
            break;
        if (errno == EINTR)
            continue;
        result = -errno;
        break;
    }
    if (!result && used + 1 == size) {
        char extra;
        ssize_t count;
        do {
            count = read(fd, &extra, 1);
        } while (count < 0 && errno == EINTR);
        if (count != 0)
            result = count < 0 ? -errno : -EOVERFLOW;
    }
    close(fd);
    if (result)
        return result;
    buffer[used] = '\0';
    return 0;
}

static int parse_unsigned_token(const char *start, const char *end, uint64_t *value)
{
    char token[32];
    size_t length = (size_t)(end - start);
    if (!length || length >= sizeof(token) || *start == '-')
        return -EINVAL;
    memcpy(token, start, length);
    token[length] = '\0';

    errno = 0;
    char *parsed_end;
    unsigned long long parsed = strtoull(token, &parsed_end, 10);
    if (errno || *parsed_end)
        return -EINVAL;
    *value = parsed;
    return 0;
}

/* The comm field can contain spaces and parentheses, so locate its final ')'
 * before walking the fixed fields. Field 4 is PPID and field 22 is starttime. */
static int parse_proc_stat(char *record, struct proc_stat_snapshot *snapshot)
{
    char *open_paren = strchr(record, '(');
    char *close_paren = strrchr(record, ')');
    if (!open_paren || !close_paren || close_paren <= open_paren || close_paren[1] != ' ')
        return -EINVAL;

    size_t comm_length = (size_t)(close_paren - open_paren - 1);
    if (comm_length >= sizeof(snapshot->comm))
        comm_length = sizeof(snapshot->comm) - 1;
    memcpy(snapshot->comm, open_paren + 1, comm_length);
    snapshot->comm[comm_length] = '\0';

    char *cursor = close_paren + 2;
    if (!*cursor || cursor[1] != ' ')
        return -EINVAL;
    cursor += 2; /* state (field 3) */

    for (unsigned int field = 4; field <= 22; field++) {
        while (*cursor == ' ')
            cursor++;
        char *end = cursor;
        while (*end && *end != ' ' && *end != '\n')
            end++;
        if (end == cursor)
            return -EINVAL;
        if (field == 4 || field == 22) {
            uint64_t value;
            if (parse_unsigned_token(cursor, end, &value))
                return -EINVAL;
            if (field == 4) {
                if (value > UINT32_MAX)
                    return -ERANGE;
                snapshot->parent_tgid = (uint32_t)value;
            } else {
                snapshot->start_ticks = value;
            }
        }
        cursor = end;
    }
    return snapshot->start_ticks ? 0 : -EINVAL;
}

static int read_proc_stat(uint32_t tgid, struct proc_stat_snapshot *snapshot)
{
    char path[64];
    char record[4096];
    if (make_proc_path(path, sizeof(path), tgid, "stat"))
        return -EINVAL;
    int result = read_small_file(path, record, sizeof(record));
    return result ? result : parse_proc_stat(record, snapshot);
}

/* Mirror the kernel's nsec_to_clock_t() conversion used by /proc/PID/stat. */
static uint64_t nanoseconds_to_clock_ticks(uint64_t nanoseconds, uint32_t hz)
{
    const uint64_t nanoseconds_per_second = 1000000000ULL;
    if (!(nanoseconds_per_second % hz))
        return nanoseconds / (nanoseconds_per_second / hz);
    if (!(hz % 512))
        return nanoseconds * (hz / 512) / (nanoseconds_per_second / 512);
    return nanoseconds * 9 /
           ((9 * nanoseconds_per_second + hz / 2) / hz);
}

static int open_pidfd(uint32_t tgid)
{
#ifdef SYS_pidfd_open
    return (int)syscall(SYS_pidfd_open, (pid_t)tgid, 0U);
#else
    (void)tgid;
    errno = ENOSYS;
    return -1;
#endif
}

static bool pidfd_is_alive(int pidfd)
{
    struct pollfd descriptor = {.fd = pidfd, .events = POLLIN};
    int result;
    do {
        result = poll(&descriptor, 1, 0);
    } while (result < 0 && errno == EINTR);
    return result == 0;
}

struct executable_snapshot {
    uint64_t inode;
    uint64_t dev;
    char path[4096];
};

static int read_executable_once(const char *proc_path,
                                struct executable_snapshot *snapshot)
{
    int fd = open(proc_path, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    struct stat metadata;
    int result = 0;
    if (fstat(fd, &metadata)) {
        result = -errno;
    } else {
        ssize_t length = readlink(proc_path, snapshot->path,
                                  sizeof(snapshot->path) - 1);
        if (length < 0)
            result = -errno;
        else if ((size_t)length == sizeof(snapshot->path) - 1)
            result = -EOVERFLOW;
        else
            snapshot->path[length] = '\0';
    }
    close(fd);
    if (result)
        return result;
    snapshot->inode = metadata.st_ino;
    snapshot->dev = metadata.st_dev;
    return 0;
}

/* Two matching reads reject an exec transition while the snapshot is taken.
 * A missing exe (kernel thread, zombie, or permission failure) still permits a
 * verified basic identity and is marked as incomplete. */
static int read_stable_executable(uint32_t tgid,
                                  struct executable_snapshot *snapshot)
{
    char path[64];
    if (make_proc_path(path, sizeof(path), tgid, "exe"))
        return -EINVAL;

    int first = read_executable_once(path, snapshot);
    if (first)
        return 0;
    struct executable_snapshot second;
    if (read_executable_once(path, &second))
        return -EAGAIN;
    if (snapshot->inode != second.inode || snapshot->dev != second.dev ||
        strcmp(snapshot->path, second.path))
        return -EAGAIN;
    return 1;
}

static uint64_t monotonic_nanoseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return 0;
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static struct process_identity *bootstrap_from_proc(
    struct enrichment_cache *cache, const struct normalized_event *event)
{
    cache->proc_attempts++;
    int pidfd = open_pidfd(event->tgid);
    if (pidfd < 0 || !pidfd_is_alive(pidfd)) {
        if (pidfd >= 0)
            close(pidfd);
        cache->proc_rejected++;
        return NULL;
    }

    struct proc_stat_snapshot first = {0}, second = {0};
    struct executable_snapshot executable = {0};
    uint64_t expected_ticks = nanoseconds_to_clock_ticks(
        event->process_start_ns, cache->clock_ticks_per_second);
    int executable_status;
    if (read_proc_stat(event->tgid, &first) || first.start_ticks != expected_ticks ||
        (executable_status = read_stable_executable(event->tgid, &executable)) < 0 ||
        read_proc_stat(event->tgid, &second) || second.start_ticks != first.start_ticks ||
        !pidfd_is_alive(pidfd)) {
        close(pidfd);
        cache->proc_rejected++;
        return NULL;
    }
    close(pidfd);

    uint64_t snapshot_time = monotonic_nanoseconds();
    if (!snapshot_time) {
        cache->proc_rejected++;
        return NULL;
    }

    struct process_identity *identity = create_identity(
        cache, event->tgid, event->process_start_ns);
    identity->source = ENRICHMENT_SOURCE_PROC;
    identity->identity_since_ns = snapshot_time;
    identity->last_seen_ns = snapshot_time;
    identity->parent_tgid = second.parent_tgid;
    copy_field(cache, identity->comm, sizeof(identity->comm),
               second.comm, sizeof(second.comm));
    if (executable_status > 0) {
        identity->executable_inode = executable.inode;
        identity->executable_dev = executable.dev;
        copy_field(cache, identity->executable, sizeof(identity->executable),
                   executable.path, sizeof(executable.path));
        const char *name = strrchr(executable.path, '/');
        name = name ? name + 1 : executable.path;
        copy_field(cache, identity->executable_name,
                   sizeof(identity->executable_name), name, strlen(name) + 1);
    } else {
        identity->capture_errors = PROCESS_EXECUTABLE_ERROR;
    }
    cache->updates++;
    cache->proc_loaded++;
    return identity;
}

int enrichment_enable_proc(struct enrichment_cache *cache)
{
    if (!cache)
        return -EINVAL;
    long ticks = sysconf(_SC_CLK_TCK);
    if (ticks <= 0 || (unsigned long)ticks > UINT32_MAX)
        return -EINVAL;
    cache->clock_ticks_per_second = (uint32_t)ticks;
    cache->proc_enabled = true;
    return 0;
}

void enrichment_observe_process(struct enrichment_cache *cache,
                                const struct process_event *event)
{
    if (!cache || !event || !event->tgid || !event->process_start_ns ||
        (event->capture_errors & PROCESS_METADATA_ERROR))
        return;
    struct process_identity *identity = find_identity(cache, event->tgid,
                                                      event->process_start_ns);
    bool proc_exec_reconciliation = identity &&
        identity->source == ENRICHMENT_SOURCE_PROC && event->type == PROCESS_EXEC;
    if (identity && event->timestamp < identity->last_seen_ns &&
        !proc_exec_reconciliation) {
        cache->stale_events++;
        return;
    }
    /* A thread creation belongs to its existing process identity. */
    if (identity && event->type == PROCESS_FORK && event->pid != event->tgid) {
        if (event->timestamp > identity->last_seen_ns)
            identity->last_seen_ns = event->timestamp;
        return;
    }
    bool created = identity == NULL;
    if (created) {
        identity = create_identity(cache, event->tgid, event->process_start_ns);
        identity->source = ENRICHMENT_SOURCE_EVENT;
        identity->identity_since_ns = event->timestamp;
        if (event->type == PROCESS_FORK) {
            struct process_identity *parent = find_identity(cache, event->ppid,
                                                            event->parent_start_ns);
            if (parent) {
                identity->source = parent->source;
                identity->executable_inode = parent->executable_inode;
                identity->executable_dev = parent->executable_dev;
                identity->exec_flags = parent->exec_flags;
                identity->capture_errors = parent->capture_errors;
                memcpy(identity->executable, parent->executable, sizeof(identity->executable));
                memcpy(identity->executable_name, parent->executable_name,
                       sizeof(identity->executable_name));
                memcpy(identity->command_line, parent->command_line,
                       sizeof(identity->command_line));
            }
        }
    }
    if (event->timestamp > identity->last_seen_ns)
        identity->last_seen_ns = event->timestamp;
    /* A worker thread's task name must not replace the process identity. */
    if (created || event->pid == event->tgid || event->type == PROCESS_EXEC) {
        identity->parent_tgid = event->ppid;
        identity->parent_start_ns = event->parent_start_ns;
        copy_field(cache, identity->comm, sizeof(identity->comm),
                   event->comm, sizeof(event->comm));
    }

    if (event->type == PROCESS_EXEC) {
        identity->source = ENRICHMENT_SOURCE_EVENT;
        identity->identity_since_ns = event->timestamp;
        identity->executable_inode = event->executable_inode;
        identity->executable_dev = event->executable_dev;
        identity->exec_flags = event->exec_flags;
        identity->capture_errors = event->capture_errors &
            (PROCESS_METADATA_ERROR | PROCESS_FILENAME_ERROR | PROCESS_EXECUTABLE_ERROR);
        copy_field(cache, identity->executable, sizeof(identity->executable),
                   event->filename, sizeof(event->filename));
        copy_field(cache, identity->executable_name, sizeof(identity->executable_name),
                   event->executable_name, sizeof(event->executable_name));
        size_t input = 0, output = 0, argument = 0;
        while (input < event->args_size && argument < event->argc &&
               output + 1 < sizeof(identity->command_line)) {
            const char *start = event->args + input;
            size_t remaining = event->args_size - input;
            const char *end = memchr(start, '\0', remaining);
            size_t length = end ? (size_t)(end - start) : remaining;
            if (argument)
                identity->command_line[output++] = ' ';
            if (length > sizeof(identity->command_line) - output - 1)
                length = sizeof(identity->command_line) - output - 1;
            memcpy(identity->command_line + output, start, length);
            output += length;
            input += end ? (size_t)(end - start) + 1 : remaining;
            argument++;
            if (!end)
                break;
        }
        identity->command_line[output] = '\0';
    }
    cache->updates++;
}

const struct process_identity *enrichment_lookup(struct enrichment_cache *cache,
                                                 const struct normalized_event *event)
{
    if (!cache || !event || !event->tgid || !event->process_start_ns) {
        if (cache)
            cache->misses++;
        return NULL;
    }
    struct process_identity *identity = find_identity(cache, event->tgid,
                                                      event->process_start_ns);
    if (!identity && cache->proc_enabled) {
        /* Retry transient failures, but avoid repeated syscalls for queued events
         * from the same dead or inaccessible process. */
        uint64_t hash = event->process_start_ns ^ (event->process_start_ns >> 32) ^
                        event->tgid;
        struct enrichment_proc_retry *retry = &cache->proc_retry[
            hash % (sizeof(cache->proc_retry) / sizeof(cache->proc_retry[0]))];
        uint64_t now = monotonic_nanoseconds();

        if (!now || retry->tgid != event->tgid ||
            retry->process_start_ns != event->process_start_ns ||
            now >= retry->retry_at_ns) {
            identity = bootstrap_from_proc(cache, event);
            if (!identity && now)
                *retry = (struct enrichment_proc_retry){
                    .tgid = event->tgid,
                    .process_start_ns = event->process_start_ns,
                    .retry_at_ns = now + 1000000000ULL,
                };
        }
    }
    /* Separate ring buffers can deliver an older event after an exec record or
     * proc snapshot. Refuse future identity rather than misattribute it. */
    if (!identity || event->timestamp < identity->identity_since_ns) {
        cache->misses++;
        return NULL;
    }
    if (event->timestamp > identity->last_seen_ns)
        identity->last_seen_ns = event->timestamp;
    cache->hits++;
    return identity;
}

const struct process_identity *print_enrichment(
    struct enrichment_cache *cache, const struct normalized_event *event)
{
    const struct process_identity *identity = enrichment_lookup(cache, event);
    printf(" ENRICHED=[%u]", identity != NULL);
    if (!identity)
        return NULL;
    printf(" ENRICHMENT_SOURCE=[%s]",
           identity->source == ENRICHMENT_SOURCE_PROC ? "proc" : "event");
    print_text_field("PROCESS_COMM", identity->comm, sizeof(identity->comm));
    print_text_field("PROCESS_EXE", identity->executable, sizeof(identity->executable));
    print_text_field("PROCESS_EXE_NAME", identity->executable_name,
                     sizeof(identity->executable_name));
    printf(" PROCESS_EXE_INODE=[%" PRIu64 "] PROCESS_EXE_DEV=[%" PRIu64 "] "
           "PROCESS_EXEC_FLAGS=[0x%x] ENRICHMENT_ERRORS=[%u] "
           "PARENT_TGID=[%u] PARENT_START_NS=[%" PRIu64 "]",
           identity->executable_inode, identity->executable_dev, identity->exec_flags,
           identity->capture_errors, identity->parent_tgid, identity->parent_start_ns);
    return identity;
}

void enrichment_rule_context(struct enrichment_cache *cache,
                             const struct process_identity *identity,
                             struct gg_process_context *context)
{
    const struct process_identity *parent;

    memset(context, 0, sizeof(*context));
    if (!identity)
        return;
    context->name = (struct gg_string_view){
        (const uint8_t *)identity->executable_name,
        strnlen(identity->executable_name, sizeof(identity->executable_name)),
    };
    context->path = (struct gg_string_view){
        (const uint8_t *)identity->executable,
        strnlen(identity->executable, sizeof(identity->executable)),
    };
    context->command_line = (struct gg_string_view){
        (const uint8_t *)identity->command_line,
        strnlen(identity->command_line, sizeof(identity->command_line)),
    };
    if (!cache || !identity->parent_tgid || !identity->parent_start_ns)
        return;
    parent = find_identity(cache, identity->parent_tgid,
                           identity->parent_start_ns);
    if (!parent)
        return;
    context->parent_name = (struct gg_string_view){
        (const uint8_t *)parent->executable_name,
        strnlen(parent->executable_name, sizeof(parent->executable_name)),
    };
    context->parent_path = (struct gg_string_view){
        (const uint8_t *)parent->executable,
        strnlen(parent->executable, sizeof(parent->executable)),
    };
}
