#include "rule_event.h"
#include "../loader/normalize.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>

static struct gg_string_view text_view(const char *text, size_t capacity,
                                       bool *valid)
{
    size_t size = strnlen(text, capacity);
    *valid = size < capacity;
    return (struct gg_string_view){(const uint8_t *)text, size};
}

static void set_string(struct gg_event_view *view, enum gg_field_id field,
                       struct gg_string_view value)
{
    view->values[field] = (struct gg_event_value){
        .type = GG_VALUE_STRING, .available = true, .string = value,
    };
}

static void set_path(struct gg_event_view *view, enum gg_field_id field,
                     struct gg_string_view value)
{
    view->values[field] = (struct gg_event_value){
        .type = GG_VALUE_PATH, .available = true, .string = value,
    };
}

static void set_integer(struct gg_event_view *view, enum gg_field_id field,
                        int64_t value)
{
    view->values[field] = (struct gg_event_value){
        .type = GG_VALUE_INTEGER, .available = true, .integer = value,
    };
}

static void set_boolean(struct gg_event_view *view, enum gg_field_id field,
                        bool value)
{
    view->values[field] = (struct gg_event_value){
        .type = GG_VALUE_BOOL, .available = true, .boolean = value,
    };
}

static void set_uid_string(struct gg_event_view *view, enum gg_field_id field,
                           char *buffer, size_t capacity, uint32_t uid)
{
    int written = snprintf(buffer, capacity, "%u", uid);
    if (written > 0 && (size_t)written < capacity)
        set_string(view, field, (struct gg_string_view){
            (const uint8_t *)buffer, (size_t)written,
        });
}

static void set_object(struct gg_event_view *view, enum gg_field_id field,
                       enum gg_value_type type, uint64_t first, uint64_t second)
{
    if (!first || !second)
        return;
    view->values[field] = (struct gg_event_value){
        .type = type, .available = true, .object = {first, second},
    };
}

static int join_path(char *output, size_t capacity,
                     struct gg_string_view directory,
                     struct gg_string_view name,
                     struct gg_string_view *joined)
{
    size_t separator = directory.size &&
                       directory.data[directory.size - 1] != '/' ? 1 : 0;
    if (!directory.size || !name.size ||
        directory.size > capacity - separator ||
        name.size >= capacity - directory.size - separator)
        return -ENAMETOOLONG;
    memcpy(output, directory.data, directory.size);
    if (separator)
        output[directory.size] = '/';
    memcpy(output + directory.size + separator, name.data, name.size);
    output[directory.size + separator + name.size] = 0;
    *joined = (struct gg_string_view){
        (const uint8_t *)output, directory.size + separator + name.size,
    };
    return 0;
}

static bool split_path(struct gg_string_view full,
                       struct gg_string_view *directory,
                       struct gg_string_view *name)
{
    size_t index = full.size;
    while (index && full.data[index - 1] != '/')
        index--;
    if (!index || index == full.size)
        return false;
    *name = (struct gg_string_view){full.data + index, full.size - index};
    *directory = (struct gg_string_view){full.data, index == 1 ? 1 : index - 1};
    return true;
}

static void set_path_group(struct gg_event_view *view,
                           enum gg_field_id directory_field,
                           enum gg_field_id name_field,
                           enum gg_field_id full_field,
                           struct gg_string_view directory,
                           struct gg_string_view name,
                           struct gg_string_view full)
{
    if (directory.size)
        set_path(view, directory_field, directory);
    if (name.size)
        set_string(view, name_field, name);
    if (full.size)
        set_path(view, full_field, full);
}

static const char *file_operation(uint32_t type)
{
    static const char *const names[] = {
        NULL, "open", "read", "write", "delete", "rename", "link",
        "symlink", "chmod", "chown", "create", "mkdir", "rmdir",
        "truncate",
    };
    return type < sizeof(names) / sizeof(names[0]) ? names[type] : NULL;
}

static const char *process_operation(uint32_t type)
{
    static const char *const names[] = {
        "fork", "exec", "exit", "exec", "ptrace", "process_vm_write",
        "mmap", "mprotect", "pkey_mprotect", "munmap",
    };
    return type < sizeof(names) / sizeof(names[0]) ? names[type] : NULL;
}

static const char *network_operation(uint32_t type)
{
    static const char *const names[] = {NULL, "connect", "bind", "accept"};
    return type < sizeof(names) / sizeof(names[0]) ? names[type] : NULL;
}

static void set_common(struct gg_event_view *view,
                       const struct normalized_event *event,
                       const char *operation, const char *process_name,
                       size_t process_name_size)
{
    const char *source = event_source_name(event->source);
    const char *outcome = event_outcome_name(event->outcome);
    memset(view, 0, sizeof(*view));
    view->timestamp = event->timestamp;
    view->source = (enum gg_source_kind)event->source;
    set_string(view, GG_FIELD_EVENT_SOURCE,
               (struct gg_string_view){(const uint8_t *)source, strlen(source)});
    set_string(view, GG_FIELD_EVENT_OPERATION,
               (struct gg_string_view){(const uint8_t *)operation, strlen(operation)});
    set_string(view, GG_FIELD_EVENT_OUTCOME,
               (struct gg_string_view){(const uint8_t *)outcome, strlen(outcome)});
    set_boolean(view, GG_FIELD_EVENT_CAPTURE_COMPLETE, event->capture_errors == 0);
    if (process_name_size)
        set_string(view, GG_FIELD_PROCESS_NAME,
                   (struct gg_string_view){(const uint8_t *)process_name,
                                           process_name_size});
    if (event->timestamp)
        set_object(view, GG_FIELD_ACTOR, GG_VALUE_PROCESS_OBJECT,
                   event->tgid, event->process_start_ns);
}

bool gg_event_get(const struct gg_event_view *view, enum gg_field_id field,
                  struct gg_event_value *value)
{
    if (!view || !value || field >= GG_FIELD_COUNT ||
        !view->values[field].available)
        return false;
    *value = view->values[field];
    return true;
}

void gg_event_apply_process_context(struct gg_event_view *view,
                                    const struct gg_process_context *context)
{
    if (!view || !context)
        return;
    if (context->name.size)
        set_string(view, GG_FIELD_PROCESS_NAME, context->name);
    if (context->path.size)
        set_path(view, GG_FIELD_PROCESS_PATH, context->path);
    if (context->command_line.size)
        set_string(view, GG_FIELD_PROCESS_COMMAND_LINE,
                   context->command_line);
    if (context->parent_name.size)
        set_string(view, GG_FIELD_PROCESS_PARENT_NAME,
                   context->parent_name);
    if (context->parent_path.size)
        set_path(view, GG_FIELD_PROCESS_PARENT_PATH,
                 context->parent_path);
}

int gg_event_from_file(const struct file_event *raw,
                       struct gg_event_view *view,
                       struct gg_event_scratch *scratch)
{
    struct normalized_event normalized;
    struct gg_string_view path, new_path, name, new_name;
    struct gg_string_view primary = {0}, directory = {0}, basename = {0};
    struct gg_string_view source = {0}, source_directory = {0}, source_name = {0};
    struct gg_string_view destination = {0}, destination_directory = {0}, destination_name = {0};
    bool path_ok, new_path_ok, name_ok, new_name_ok, comm_ok;
    struct gg_string_view comm;
    const char *operation;

    if (!raw || !view || !scratch || normalize_file_event(raw, &normalized))
        return -EINVAL;
    operation = file_operation(raw->type);
    if (!operation)
        return -EINVAL;
    memset(scratch, 0, sizeof(*scratch));
    path = text_view(raw->path, sizeof(raw->path), &path_ok);
    new_path = text_view(raw->new_path, sizeof(raw->new_path), &new_path_ok);
    name = text_view(raw->file_name, sizeof(raw->file_name), &name_ok);
    new_name = text_view(raw->new_file_name, sizeof(raw->new_file_name), &new_name_ok);
    comm = text_view(raw->comm, sizeof(raw->comm), &comm_ok);
    if (!path_ok || !new_path_ok || !name_ok || !new_name_ok || !comm_ok)
        return -EINVAL;
    set_common(view, &normalized, operation, (const char *)comm.data, comm.size);
    set_uid_string(view, GG_FIELD_PROCESS_USER_NAME, scratch->process_user,
                   sizeof(scratch->process_user), raw->uid);
    if (raw->capture_errors & FILE_METADATA_ERROR)
        view->values[GG_FIELD_ACTOR].available = false;

    switch (raw->type) {
    case FILE_CREATE: case FILE_DELETE: case DIR_CREATE: case DIR_DELETE:
    case FILE_SYMLINK:
        if (!(raw->capture_errors & (FILE_PATH_ERROR | FILE_NAME_ERROR)) &&
            join_path(scratch->primary_path, sizeof(scratch->primary_path),
                      path, name, &primary) == 0) {
            directory = path;
            basename = name;
        }
        break;
    case FILE_RENAME:
        if (!(raw->capture_errors & (FILE_PATH_ERROR | FILE_NAME_ERROR)) &&
            join_path(scratch->source_path, sizeof(scratch->source_path),
                      path, name, &source) == 0) {
            source_directory = path;
            source_name = name;
        }
        if (!(raw->capture_errors & (FILE_NEW_PATH_ERROR | FILE_NEW_NAME_ERROR)) &&
            join_path(scratch->destination_path,
                      sizeof(scratch->destination_path), new_path, new_name,
                      &destination) == 0) {
            destination_directory = new_path;
            destination_name = new_name;
            primary = destination;
            directory = new_path;
            basename = new_name;
        }
        break;
    case FILE_LINK:
        if (!(raw->capture_errors & (FILE_NEW_PATH_ERROR | FILE_NEW_NAME_ERROR)) &&
            join_path(scratch->destination_path,
                      sizeof(scratch->destination_path), new_path, new_name,
                      &destination) == 0) {
            destination_directory = new_path;
            destination_name = new_name;
            primary = destination;
            directory = new_path;
            basename = new_name;
        }
        if (!(raw->capture_errors & FILE_NAME_ERROR))
            source_name = name;
        break;
    default:
        if (!(raw->capture_errors & FILE_PATH_ERROR)) {
            primary = path;
            if (!split_path(path, &directory, &basename) && name.size)
                basename = name;
        }
        break;
    }
    set_path_group(view, GG_FIELD_FILE_DIRECTORY, GG_FIELD_FILE_NAME,
                   GG_FIELD_FILE_FULL_PATH, directory, basename, primary);
    set_path_group(view, GG_FIELD_FILE_SOURCE_DIRECTORY,
                   GG_FIELD_FILE_SOURCE_NAME, GG_FIELD_FILE_SOURCE_FULL_PATH,
                   source_directory, source_name, source);
    set_path_group(view, GG_FIELD_FILE_DESTINATION_DIRECTORY,
                   GG_FIELD_FILE_DESTINATION_NAME,
                   GG_FIELD_FILE_DESTINATION_FULL_PATH,
                   destination_directory, destination_name, destination);
    if (raw->type == FILE_SYMLINK &&
        !(raw->capture_errors & FILE_NEW_PATH_ERROR) && new_path.size)
        set_string(view, GG_FIELD_FILE_LINK_TARGET, new_path);
    if (!(raw->capture_errors & FILE_METADATA_ERROR))
        set_object(view, GG_FIELD_FILE, GG_VALUE_FILE_OBJECT,
                   raw->dev, raw->inode);
    if (raw->type == FILE_OPEN)
        set_integer(view, GG_FIELD_FILE_OPEN_FLAGS, raw->flags);
    if (raw->type == FILE_RENAME)
        set_integer(view, GG_FIELD_FILE_RENAME_FLAGS, raw->rename_flags);
    if (!(raw->capture_errors & FILE_METADATA_ERROR)) {
        set_integer(view, GG_FIELD_FILE_MODE, raw->mode);
        set_boolean(view, GG_FIELD_FILE_EXECUTABLE, (raw->mode & 0111) != 0);
        set_boolean(view, GG_FIELD_FILE_ALLOWED, raw->lsm_ret == 0);
        if (raw->owner_valid)
            set_uid_string(view, GG_FIELD_FILE_OWNER_NAME,
                           scratch->file_owner, sizeof(scratch->file_owner),
                           raw->owner_uid);
    }
    if (raw->type == FILE_CHOWN) {
        if (raw->new_uid != UINT32_MAX)
            set_integer(view, GG_FIELD_FILE_OWNER_UID, raw->new_uid);
        if (raw->new_gid != UINT32_MAX)
            set_integer(view, GG_FIELD_FILE_OWNER_GID, raw->new_gid);
    }
    if (raw->type == DIR_CREATE || raw->type == DIR_DELETE)
        set_string(view, GG_FIELD_FILE_TYPE,
                   (struct gg_string_view){(const uint8_t *)"directory", 9});
    return 0;
}

static int set_arguments(const struct process_event *raw,
                         struct gg_event_view *view,
                         struct gg_event_scratch *scratch)
{
    size_t offset = 0, command_size = 0, count = 0;
    bool locally_truncated = false;
    if (raw->args_size > sizeof(raw->args))
        return -EINVAL;
    while (offset < raw->args_size && count < raw->argc &&
           count < GG_EVENT_MAX_ARGUMENTS) {
        const char *argument = raw->args + offset;
        size_t remaining = raw->args_size - offset;
        const char *end = memchr(argument, 0, remaining);
        size_t size = end ? (size_t)(end - argument) : remaining;
        scratch->arguments[count++] = (struct gg_string_view){
            (const uint8_t *)argument, size,
        };
        if (!end)
            locally_truncated = true;
        if (command_size) {
            if (command_size + 1 >= sizeof(scratch->command_line)) {
                locally_truncated = true;
                break;
            }
            scratch->command_line[command_size++] = ' ';
        }
        if (size > sizeof(scratch->command_line) - command_size - 1) {
            size = sizeof(scratch->command_line) - command_size - 1;
            locally_truncated = true;
        }
        memcpy(scratch->command_line + command_size, argument, size);
        command_size += size;
        offset += end ? (size_t)(end - argument) + 1 : remaining;
    }
    scratch->command_line[command_size] = 0;
    view->values[GG_FIELD_PROCESS_ARGUMENTS] = (struct gg_event_value){
        .type = GG_VALUE_LIST, .available = true,
        .strings = {scratch->arguments, count},
    };
    set_boolean(view, GG_FIELD_PROCESS_ARGUMENTS_TRUNCATED,
                (raw->exec_flags & PROCESS_EXEC_ARGS_TRUNCATED) != 0 ||
                (raw->capture_errors & PROCESS_ARGUMENT_ERROR) != 0 ||
                locally_truncated || offset < raw->args_size ||
                count < raw->argc);
    set_string(view, GG_FIELD_PROCESS_COMMAND_LINE,
               (struct gg_string_view){
                   (const uint8_t *)scratch->command_line, command_size,
               });
    return 0;
}

int gg_event_from_process(const struct process_event *raw,
                          struct gg_event_view *view,
                          struct gg_event_scratch *scratch)
{
    struct normalized_event normalized;
    struct gg_string_view comm, parent_comm, filename, executable_name;
    bool comm_ok, parent_ok, filename_ok, executable_ok;
    const char *operation;

    if (!raw || !view || !scratch || normalize_process_event(raw, &normalized))
        return -EINVAL;
    operation = process_operation(raw->type);
    if (!operation)
        return -EINVAL;
    memset(scratch, 0, sizeof(*scratch));
    comm = text_view(raw->comm, sizeof(raw->comm), &comm_ok);
    parent_comm = text_view(raw->parent_comm, sizeof(raw->parent_comm), &parent_ok);
    filename = text_view(raw->filename, sizeof(raw->filename), &filename_ok);
    executable_name = text_view(raw->executable_name,
                                sizeof(raw->executable_name), &executable_ok);
    if (!comm_ok || !parent_ok || !filename_ok || !executable_ok)
        return -EINVAL;
    set_common(view, &normalized, operation, (const char *)comm.data, comm.size);
    set_uid_string(view, GG_FIELD_PROCESS_USER_NAME, scratch->process_user,
                   sizeof(scratch->process_user), raw->uid);
    if (raw->capture_errors & PROCESS_METADATA_ERROR)
        view->values[GG_FIELD_ACTOR].available = false;
    set_integer(view, GG_FIELD_PROCESS_UID, raw->uid);
    set_integer(view, GG_FIELD_PROCESS_GID, raw->gid);
    set_integer(view, GG_FIELD_PROCESS_EUID, raw->euid);
    set_integer(view, GG_FIELD_PROCESS_EGID, raw->egid);
    if (raw->parent_start_ns && raw->ppid) {
        set_object(view, GG_FIELD_PARENT, GG_VALUE_PROCESS_OBJECT,
                   raw->ppid, raw->parent_start_ns);
        if (parent_comm.size)
            set_string(view, GG_FIELD_PARENT_NAME, parent_comm);
        if (parent_comm.size)
            set_string(view, GG_FIELD_PROCESS_PARENT_NAME, parent_comm);
    }
    if (raw->type == PROCESS_EXEC || raw->type == PROCESS_EXEC_BLOCKED) {
        if (!(raw->capture_errors & PROCESS_FILENAME_ERROR) && filename.size)
            set_path(view, GG_FIELD_PROCESS_EXECUTABLE_PATH, filename);
        if (!(raw->capture_errors & PROCESS_FILENAME_ERROR) && filename.size)
            set_path(view, GG_FIELD_PROCESS_PATH, filename);
        if (!(raw->capture_errors & PROCESS_EXECUTABLE_ERROR)) {
            if (executable_name.size)
                set_string(view, GG_FIELD_PROCESS_EXECUTABLE_NAME,
                           executable_name);
            if (executable_name.size)
                set_string(view, GG_FIELD_PROCESS_NAME, executable_name);
            set_object(view, GG_FIELD_EXECUTABLE, GG_VALUE_FILE_OBJECT,
                       raw->executable_dev, raw->executable_inode);
            set_boolean(view, GG_FIELD_PROCESS_EXECUTABLE_MEMORY_BACKED,
                        (raw->exec_flags & PROCESS_EXEC_MEMORY_FS) != 0);
            set_boolean(view, GG_FIELD_PROCESS_EXECUTABLE_UNLINKED,
                        (raw->exec_flags & PROCESS_EXEC_UNLINKED) != 0);
        }
        if (raw->type == PROCESS_EXEC &&
            set_arguments(raw, view, scratch) != 0)
            return -EINVAL;
        if (raw->type == PROCESS_EXEC_BLOCKED)
            set_boolean(view, GG_FIELD_PROCESS_ARGUMENTS_TRUNCATED,
                        (raw->exec_flags & PROCESS_EXEC_ARGS_TRUNCATED) != 0);
    }
    if ((raw->type == PROCESS_PTRACE || raw->type == PROCESS_VM_WRITE) &&
        !(raw->capture_errors & PROCESS_METADATA_ERROR)) {
        bool writes = raw->target_pid_valid && raw->target_pid_arg > 0;

        if (raw->type == PROCESS_VM_WRITE)
            writes = writes && raw->syscall_ret > 0;
        else
            writes = writes && raw->syscall_ret >= 0 &&
                (raw->ptrace_request == PTRACE_POKETEXT ||
                 raw->ptrace_request == PTRACE_POKEDATA ||
                 raw->ptrace_request == PTRACE_POKEUSER ||
                 raw->ptrace_request == PTRACE_SETREGSET);
        set_boolean(view, GG_FIELD_PROCESS_ACCESS_WRITE, writes);
    }
    return 0;
}

int gg_event_from_memory(const struct process_memory_event *raw,
                         struct gg_event_view *view,
                         struct gg_event_scratch *scratch)
{
    struct normalized_event normalized;
    struct gg_string_view comm;
    bool comm_ok;
    const char *operation;
    uint64_t start;

    if (!raw || !view || !scratch || normalize_memory_event(raw, &normalized))
        return -EINVAL;
    operation = process_operation(raw->type);
    if (!operation)
        return -EINVAL;
    memset(scratch, 0, sizeof(*scratch));
    comm = text_view(raw->comm, sizeof(raw->comm), &comm_ok);
    if (!comm_ok)
        return -EINVAL;
    set_common(view, &normalized, operation, (const char *)comm.data, comm.size);
    set_uid_string(view, GG_FIELD_PROCESS_USER_NAME, scratch->process_user,
                   sizeof(scratch->process_user), raw->uid);
    if (raw->capture_errors)
        view->values[GG_FIELD_ACTOR].available = false;
    /* Only mmap reveals backing type. Treat it as unavailable for protection
     * changes instead of turning missing telemetry into a false value. */
    if (raw->type == PROCESS_MMAP)
        set_boolean(view, GG_FIELD_MEMORY_ANONYMOUS,
                    (raw->mmap_flags & MAP_ANONYMOUS) != 0);
    if (raw->type != PROCESS_MUNMAP) {
        set_boolean(view, GG_FIELD_MEMORY_READ,
                    (raw->requested_prot & PROT_READ) != 0);
        set_boolean(view, GG_FIELD_MEMORY_WRITE,
                    (raw->requested_prot & PROT_WRITE) != 0);
        set_boolean(view, GG_FIELD_MEMORY_EXECUTE,
                    (raw->requested_prot & PROT_EXEC) != 0);
    }
    start = raw->type == PROCESS_MMAP && raw->syscall_ret >= 0 ?
            (uint64_t)raw->syscall_ret : raw->address;
    if (raw->length) {
        view->values[GG_FIELD_MEMORY_REGION] = (struct gg_event_value){
            .type = GG_VALUE_MEMORY_RANGE, .available = true,
            .range = {start, raw->length},
        };
    }
    return 0;
}

int gg_event_from_network(const struct network_event *raw,
                          struct gg_event_view *view,
                          struct gg_event_scratch *scratch)
{
    struct normalized_event normalized;
    struct gg_string_view comm;
    bool comm_ok, loopback = false, private = false;
    const char *operation, *family;
    uint8_t family_size;

    if (!raw || !view || !scratch || normalize_network_event(raw, &normalized))
        return -EINVAL;
    operation = network_operation(raw->type);
    if (!operation)
        return -EINVAL;
    memset(scratch, 0, sizeof(*scratch));
    comm = text_view(raw->comm, sizeof(raw->comm), &comm_ok);
    if (!comm_ok)
        return -EINVAL;
    set_common(view, &normalized, operation, (const char *)comm.data, comm.size);
    set_uid_string(view, GG_FIELD_PROCESS_USER_NAME, scratch->process_user,
                   sizeof(scratch->process_user), raw->uid);
    if (raw->capture_errors & NETWORK_METADATA_ERROR)
        view->values[GG_FIELD_ACTOR].available = false;
    if (!(raw->capture_errors & NETWORK_PROTOCOL_ERROR)) {
        if (raw->protocol == IPPROTO_TCP)
            set_string(view, GG_FIELD_NETWORK_PROTOCOL,
                       (struct gg_string_view){(const uint8_t *)"tcp", 3});
        else if (raw->protocol == IPPROTO_UDP)
            set_string(view, GG_FIELD_NETWORK_PROTOCOL,
                       (struct gg_string_view){(const uint8_t *)"udp", 3});
    }
    if (raw->capture_errors & (NETWORK_ADDRESS_ERROR | NETWORK_ADDRESS_NOT_REQUESTED))
        return 0;
    if (raw->address_family == AF_INET) {
        family = "ipv4";
        family_size = 4;
        loopback = raw->address[0] == 127;
        private = raw->address[0] == 10 ||
                  (raw->address[0] == 172 && (raw->address[1] & 0xf0) == 16) ||
                  (raw->address[0] == 192 && raw->address[1] == 168);
    } else if (raw->address_family == AF_INET6) {
        static const uint8_t loopback6[16] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        };
        family = "ipv6";
        family_size = 6;
        loopback = memcmp(raw->address, loopback6, sizeof(loopback6)) == 0;
        private = (raw->address[0] & 0xfe) == 0xfc ||
                  (raw->address[0] == 0xfe && (raw->address[1] & 0xc0) == 0x80);
    } else {
        return 0;
    }
    if (!inet_ntop(raw->address_family, raw->address,
                   scratch->network_address,
                   sizeof(scratch->network_address)))
        return -EINVAL;
    set_string(view, GG_FIELD_NETWORK_FAMILY,
               (struct gg_string_view){(const uint8_t *)family, family_size});
    view->values[GG_FIELD_NETWORK_ADDRESS] = (struct gg_event_value){
        .type = GG_VALUE_IP, .available = true,
        .ip = {.family = raw->address_family == AF_INET ? 4 : 6},
    };
    memcpy(view->values[GG_FIELD_NETWORK_ADDRESS].ip.bytes, raw->address,
           raw->address_family == AF_INET ? 4 : 16);
    set_integer(view, GG_FIELD_NETWORK_PORT, ntohs(raw->port));
    set_boolean(view, GG_FIELD_NETWORK_LOOPBACK, loopback);
    set_boolean(view, GG_FIELD_NETWORK_PRIVATE, private);
    if (raw->type == NETWORK_CONNECT) {
        set_string(view, GG_FIELD_NETWORK_DESTINATION_IP,
                   (struct gg_string_view){
                       (const uint8_t *)scratch->network_address,
                       strlen(scratch->network_address),
                   });
        set_integer(view, GG_FIELD_NETWORK_DESTINATION_PORT,
                    ntohs(raw->port));
    } else {
        set_string(view, GG_FIELD_NETWORK_SOURCE_IP,
                   (struct gg_string_view){
                       (const uint8_t *)scratch->network_address,
                       strlen(scratch->network_address),
                   });
        set_integer(view, GG_FIELD_NETWORK_SOURCE_PORT, ntohs(raw->port));
    }
    return 0;
}
