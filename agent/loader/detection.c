#include "detection.h"

#include <stdbool.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>

/* Subtraction avoids overflow and rejects evidence from the future. */
static bool recent(uint64_t now, uint64_t before, uint64_t window)
{
    return before && now >= before && now - before <= window;
}

static bool valid_range(uint64_t address, uint64_t length)
{
    return length && length <= UINT64_MAX - address;
}

static bool overlaps(uint64_t first, uint64_t first_length,
                     uint64_t second, uint64_t second_length)
{
    return first < second + second_length && second < first + first_length;
}

/* ponytail: a bounded linear table keeps ownership obvious. Replace it with a
 * hash only if profiling shows lookup cost matters; report evictions either way. */
static struct detection_process *find_process(struct detector *detector, uint32_t tgid,
                                              uint64_t start, uint64_t now, bool create)
{
    struct detection_process *oldest = &detector->processes[0];
    struct detection_process *empty = NULL;

    for (size_t i = 0; i < DETECTION_PROCESS_CAPACITY; i++) {
        struct detection_process *process = &detector->processes[i];
        if (process->tgid == tgid && process->process_start_ns == start) {
            /* Do not join late/out-of-order records into a newer sequence. */
            if (now < process->last_seen_ns) {
                detector->skipped++;
                return NULL;
            }
            process->last_seen_ns = now;
            return process;
        }
        if (!process->tgid && !empty)
            empty = process;
        if (process->last_seen_ns < oldest->last_seen_ns)
            oldest = process;
    }
    if (!create)
        return NULL;
    struct detection_process *process = empty ? empty : oldest;
    if (!empty)
        detector->state_evictions++;
    memset(process, 0, sizeof(*process));
    process->tgid = tgid;
    process->process_start_ns = start;
    process->last_seen_ns = now;
    return process;
}

static uint32_t suppress_repeats(struct detector *detector, struct detection_process *process,
                                 uint64_t now, uint32_t candidates)
{
    uint32_t alerts = 0;
    for (size_t i = 0; i < DETECTION_RULE_COUNT; i++) {
        uint32_t rule = 1U << i;
        if (!(candidates & rule))
            continue;
        if (recent(now, process->last_alert_ns[i], DETECTION_COOLDOWN_NS)) {
            detector->suppressed++;
        } else {
            process->last_alert_ns[i] = now;
            detector->emitted++;
            alerts |= rule;
        }
    }
    return alerts;
}

static bool process_write(const struct process_event *event)
{
    if (!event->target_pid_valid || event->target_pid_arg <= 0)
        return false;
    if (event->type == PROCESS_VM_WRITE)
        return event->syscall_ret > 0; /* Zero bytes is not a memory write. */
    if (event->type != PROCESS_PTRACE || event->syscall_ret < 0)
        return false;
    return event->ptrace_request == PTRACE_POKETEXT ||
           event->ptrace_request == PTRACE_POKEDATA ||
           event->ptrace_request == PTRACE_POKEUSER ||
           event->ptrace_request == PTRACE_SETREGSET;
}

struct detection_result detect_process(struct detector *detector, const struct process_event *event)
{
    struct detection_result result = {0};
    if (event->type != PROCESS_EXEC && event->type != PROCESS_EXEC_BLOCKED &&
        !process_write(event))
        return result;
    if (!event->tgid || !event->process_start_ns || !event->timestamp ||
        (event->capture_errors & PROCESS_METADATA_ERROR)) {
        detector->skipped++;
        return result;
    }
    struct detection_process *process = find_process(detector, event->tgid,
                                                     event->process_start_ns, event->timestamp, true);
    if (!process)
        return result;
    uint32_t candidates = 0;
    if (event->type == PROCESS_EXEC) {
        /* Exec replaces the address space even when the process identity is stable. */
        memset(process->mappings, 0, sizeof(process->mappings));
        process->last_exec_memory_ns = 0;
        process->last_anonymous_exec_ns = 0;
        if (!(event->capture_errors & PROCESS_EXECUTABLE_ERROR) &&
            (event->exec_flags & (PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED)) ==
            (PROCESS_EXEC_MEMORY_FS | PROCESS_EXEC_UNLINKED)) {
            candidates |= DETECT_ANONYMOUS_EXEC;
            process->last_anonymous_exec_ns = event->timestamp;
        }
    } else if (event->type == PROCESS_EXEC_BLOCKED) {
        if (event->policy_ret < 0)
            candidates |= DETECT_POLICY_BLOCK;
    } else {
        candidates |= DETECT_PROCESS_WRITE;
        /* Same caller did both activities. Target namespace IDs are deliberately
         * not joined to host TGIDs; this is not proof of target code execution. */
        if (recent(event->syscall_started_ns, process->last_exec_memory_ns, DETECTION_WINDOW_NS)) {
            candidates |= DETECT_MEMORY_EXEC_PROCESS_WRITE;
            result.prior_memory_ns = process->last_exec_memory_ns;
        }
    }
    result.rules = suppress_repeats(detector, process, event->timestamp, candidates);
    return result;
}

struct detection_result detect_network(struct detector *detector,
                                       const struct network_event *event)
{
    struct detection_result result = {0};
    if (event->type != NETWORK_CONNECT)
        return result;
    if (!event->tgid || !event->process_start_ns || !event->timestamp ||
        !event->syscall_started_ns || (event->capture_errors & NETWORK_METADATA_ERROR) ||
        (event->address_family != AF_INET && event->address_family != AF_INET6)) {
        detector->skipped++;
        return result;
    }
    struct detection_process *process = find_process(detector, event->tgid,
                                                     event->process_start_ns,
                                                     event->timestamp, false);
    if (!process)
        return result;
    uint32_t candidates = 0;
    if (recent(event->syscall_started_ns, process->last_anonymous_exec_ns,
               DETECTION_NETWORK_WINDOW_NS)) {
        candidates |= DETECT_ANONYMOUS_EXEC_NETWORK;
        result.prior_anonymous_exec_ns = process->last_anonymous_exec_ns;
    }
    if (recent(event->syscall_started_ns, process->last_exec_memory_ns,
               DETECTION_NETWORK_WINDOW_NS)) {
        candidates |= DETECT_EXEC_MEMORY_NETWORK;
        result.prior_memory_ns = process->last_exec_memory_ns;
    }
    result.rules = suppress_repeats(detector, process, event->timestamp, candidates);
    return result;
}

static void forget_overlaps(struct detection_process *process, uint64_t address, uint64_t length)
{
    for (size_t i = 0; i < DETECTION_MAPPING_CAPACITY; i++) {
        struct detection_mapping *mapping = &process->mappings[i];
        if (mapping->timestamp && overlaps(address, length, mapping->address, mapping->length))
            memset(mapping, 0, sizeof(*mapping));
    }
}

struct detection_result detect_memory(struct detector *detector, const struct process_memory_event *event)
{
    struct detection_result result = {0};
    if (!event->tgid || !event->process_start_ns || !event->timestamp || event->capture_errors) {
        detector->skipped++;
        return result;
    }
    if (event->type != PROCESS_MMAP && event->type != PROCESS_MPROTECT &&
        event->type != PROCESS_PKEY_MPROTECT && event->type != PROCESS_MUNMAP)
        return result;
    if (event->type == PROCESS_MMAP && event->syscall_ret < 0)
        return result;
    uint64_t address = event->type == PROCESS_MMAP ? (uint64_t)event->syscall_ret : event->address;
    if (!valid_range(address, event->length))
        return result;
    bool creates_state = event->syscall_ret >= 0 && event->type != PROCESS_MUNMAP;
    struct detection_process *process = find_process(detector, event->tgid,
                                                     event->process_start_ns, event->timestamp, creates_state);
    if (!process)
        return result;
    if (event->syscall_ret < 0) {
        /* mprotect may partially change a multi-VMA range before failing. Drop
         * its old evidence conservatively, and never emit a success alert. */
        if (event->type == PROCESS_MPROTECT || event->type == PROCESS_PKEY_MPROTECT)
            forget_overlaps(process, address, event->length);
        return result;
    }
    if (event->type == PROCESS_MUNMAP) {
        forget_overlaps(process, address, event->length);
        return result;
    }

    uint32_t candidates = 0;
    if (event->requested_prot & PROT_EXEC) {
        process->last_exec_memory_ns = event->timestamp;
        if (event->requested_prot & PROT_WRITE)
            candidates |= DETECT_WX_MEMORY;
        if (event->type == PROCESS_MPROTECT || event->type == PROCESS_PKEY_MPROTECT) {
            for (size_t i = 0; i < DETECTION_MAPPING_CAPACITY; i++) {
                struct detection_mapping *mapping = &process->mappings[i];
                if (!recent(event->syscall_started_ns, mapping->timestamp, DETECTION_WINDOW_NS) ||
                    address < mapping->address)
                    continue;
                uint64_t offset = address - mapping->address;
                if (offset <= mapping->length && event->length <= mapping->length - offset) {
                    candidates |= DETECT_WRITABLE_MMAP_EXEC;
                    result.prior_mapping_ns = mapping->timestamp;
                    result.prior_mapping_address = mapping->address;
                    break;
                }
            }
        }
    }
    if (event->type == PROCESS_MMAP) {
        /* Successful address reuse invalidates prior observations, including MAP_FIXED. */
        forget_overlaps(process, address, event->length);
        if ((event->mmap_flags & MAP_ANONYMOUS) && (event->requested_prot & PROT_WRITE) &&
            !(event->requested_prot & PROT_EXEC)) {
            struct detection_mapping *slot = &process->mappings[0];
            for (size_t i = 0; i < DETECTION_MAPPING_CAPACITY; i++) {
                struct detection_mapping *mapping = &process->mappings[i];
                if (!recent(event->timestamp, mapping->timestamp, DETECTION_WINDOW_NS)) {
                    slot = mapping;
                    break;
                }
                if (mapping->timestamp < slot->timestamp)
                    slot = mapping;
            }
            if (recent(event->timestamp, slot->timestamp, DETECTION_WINDOW_NS))
                detector->mapping_evictions++;
            *slot = (struct detection_mapping){event->timestamp, address, event->length};
        }
    }
    result.rules = suppress_repeats(detector, process, event->timestamp, candidates);
    return result;
}
