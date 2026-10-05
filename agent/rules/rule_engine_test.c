#include "rule_event.h"
#include "rules.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

struct matches {
    size_t count;
    char identifiers[8][64];
    size_t evidence[8];
};

static void record_match(const struct gg_rule_match *match, void *opaque)
{
    struct matches *matches = opaque;
    assert(matches->count < 8);
    assert(match->identifier_size < sizeof(matches->identifiers[0]));
    memcpy(matches->identifiers[matches->count], match->identifier,
           match->identifier_size);
    matches->identifiers[matches->count][match->identifier_size] = 0;
    matches->evidence[matches->count] = match->condition_count;
    matches->count++;
}

static struct gg_rule_image *compile_rules(const char *source)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("engine.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    if (gg_rules_compile(syntax, &image, &diagnostics) != 0) {
        size_t index;
        for (index = 0; index < diagnostics.count; index++)
            fprintf(stderr, "compile diagnostic at %u:%u: %s\n",
                    diagnostics.items[index].location.line,
                    diagnostics.items[index].location.column,
                    diagnostics.items[index].message);
        assert(image != NULL);
    }
    gg_syntax_pack_free(syntax);
    return image;
}

static void test_file_paths(void)
{
    struct file_event event = {
        .timestamp = 1, .process_start_ns = 2, .tgid = 10,
        .uid = 1000, .gid = 1000, .inode = 20, .dev = 30,
    };
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct gg_event_value value;

    event.type = FILE_CREATE;
    strcpy(event.path, "/tmp");
    strcpy(event.file_name, "payload.bin");
    strcpy(event.comm, "writer");
    assert(gg_event_from_file(&event, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_FILE_FULL_PATH, &value));
    assert(value.string.size == strlen("/tmp/payload.bin"));
    assert(memcmp(value.string.data, "/tmp/payload.bin", value.string.size) == 0);

    event.type = FILE_RENAME;
    strcpy(event.path, "/tmp/old");
    strcpy(event.file_name, "old.bin");
    strcpy(event.new_path, "/opt/bin");
    strcpy(event.new_file_name, "new.bin");
    assert(gg_event_from_file(&event, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_FILE_FULL_PATH, &value));
    assert(value.string.size == strlen("/opt/bin/new.bin"));
    assert(gg_event_get(&view, GG_FIELD_FILE_SOURCE_FULL_PATH, &value));
    assert(value.string.size == strlen("/tmp/old/old.bin"));
}

static void test_process_memory_and_network_views(void)
{
    struct process_event process = {
        .timestamp = 10, .process_start_ns = 20, .parent_start_ns = 5,
        .pid = 50, .tgid = 50, .ppid = 2, .type = PROCESS_EXEC,
        .executable_inode = 100, .executable_dev = 200, .argc = 3,
    };
    struct process_memory_event memory = {
        .timestamp = 11, .process_start_ns = 20, .tgid = 50,
        .type = PROCESS_MMAP, .syscall_ret = 0x8000, .length = 4096,
        .requested_prot = PROT_READ | PROT_WRITE | PROT_EXEC,
        .mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS,
    };
    struct network_event network = {
        .timestamp = 12, .process_start_ns = 20, .tgid = 50,
        .type = NETWORK_CONNECT, .address_family = AF_INET,
        .port = htons(443), .syscall_ret = 0,
    };
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct gg_event_value value;
    static const char arguments[] = "bash\0-c\0curl example\0";

    strcpy(process.comm, "bash");
    strcpy(process.parent_comm, "systemd");
    strcpy(process.filename, "/usr/bin/bash");
    strcpy(process.executable_name, "bash");
    memcpy(process.args, arguments, sizeof(arguments));
    process.args_size = sizeof(arguments) - 1;
    assert(gg_event_from_process(&process, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_PROCESS_ARGUMENTS, &value));
    assert(value.strings.count == 3);
    assert(gg_event_get(&view, GG_FIELD_PARENT, &value));
    assert(!gg_event_get(&view, GG_FIELD_TARGET, &value));

    assert(gg_event_from_memory(&memory, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_MEMORY_ANONYMOUS, &value) && value.boolean);
    assert(gg_event_get(&view, GG_FIELD_MEMORY_EXECUTE, &value) && value.boolean);
    assert(gg_event_get(&view, GG_FIELD_MEMORY_REGION, &value));
    assert(value.range.start == 0x8000 && value.range.length == 4096);

    memory.type = PROCESS_MPROTECT;
    memory.address = 0x9000;
    memory.syscall_ret = 0;
    assert(gg_event_from_memory(&memory, &view, &scratch) == 0);
    assert(!gg_event_get(&view, GG_FIELD_MEMORY_ANONYMOUS, &value));
    memory.type = PROCESS_MUNMAP;
    assert(gg_event_from_memory(&memory, &view, &scratch) == 0);
    assert(!gg_event_get(&view, GG_FIELD_MEMORY_EXECUTE, &value));

    assert(inet_pton(AF_INET, "10.1.2.3", network.address) == 1);
    strcpy(network.comm, "curl");
    assert(gg_event_from_network(&network, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_NETWORK_PORT, &value));
    assert(value.integer == 443);
    assert(gg_event_get(&view, GG_FIELD_NETWORK_PRIVATE, &value) && value.boolean);
}

static void test_standalone_matches_and_cooldown(void)
{
    static const char source[] =
        "version 1;"
        " rule exact_file { author \"A\"; created \"2026-10-05\"; modified \"2026-10-05\"; severity high; confidence high;"
        "  match file where operation == \"create\" and file.full_path == \"/tmp/payload.bin\"; }"
        " rule path_boundary { author \"A\"; created \"2026-10-05\"; modified \"2026-10-05\"; severity low; confidence high;"
        "  match file where file.full_path matches \"/tmp/*\"; }"
        " rule missing_target { author \"A\"; created \"2026-10-05\"; modified \"2026-10-05\"; severity low; confidence low;"
        "  match process where not (target.name == \"sshd\"); }"
        " rule shell_command { author \"A\"; created \"2026-10-05\"; modified \"2026-10-05\"; severity medium; confidence high;"
        "  match process where operation == \"exec\" and process.command_line contains \"curl\" and not process.arguments_truncated; }"
        " rule anonymous_wx { author \"A\"; created \"2026-10-05\"; modified \"2026-10-05\"; severity high; confidence high;"
        "  match process where operation == \"mmap\" and event.outcome == \"success\" and memory.anonymous and memory.write and memory.execute; }"
        " rule private_connect { author \"A\"; created \"2026-10-05\"; modified \"2026-10-05\"; severity low; confidence high;"
        "  match network where operation == \"connect\" and event.outcome == \"success\" and network.address in cidr\"10.0.0.0/8\" and network.port == 443; }";
    struct gg_rule_image *image = compile_rules(source);
    struct gg_engine engine;
    struct matches matches = {0};
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct file_event event = {
        .timestamp = 1000000000ULL, .process_start_ns = 2, .tgid = 10,
        .inode = 20, .dev = 30, .type = FILE_CREATE,
    };
    struct process_event process = {
        .timestamp = 2000000000ULL, .process_start_ns = 3, .tgid = 11,
        .type = PROCESS_EXEC, .argc = 3,
    };
    struct process_memory_event memory = {
        .timestamp = 3000000000ULL, .process_start_ns = 3, .tgid = 11,
        .type = PROCESS_MMAP, .syscall_ret = 0x9000, .length = 4096,
        .requested_prot = PROT_WRITE | PROT_EXEC,
        .mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS,
    };
    struct network_event network = {
        .timestamp = 4000000000ULL, .process_start_ns = 3, .tgid = 11,
        .type = NETWORK_CONNECT, .address_family = AF_INET,
        .port = htons(443), .syscall_ret = 0,
    };
    static const char arguments[] = "bash\0-c\0curl example\0";

    strcpy(event.path, "/tmp");
    strcpy(event.file_name, "payload.bin");
    assert(gg_engine_init(&engine, image) == 0);
    assert(gg_event_from_file(&event, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 2);
    assert(matches.count == 2 && matches.evidence[0] > 0);
    event.timestamp++;
    assert(gg_event_from_file(&event, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 0);
    event.timestamp += 31000000000ULL;
    assert(gg_event_from_file(&event, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 2);

    strcpy(event.path, "/tmp/a");
    strcpy(event.file_name, "nested.bin");
    event.timestamp += 31000000000ULL;
    assert(gg_event_from_file(&event, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 0);

    strcpy(process.comm, "bash");
    memcpy(process.args, arguments, sizeof(arguments));
    process.args_size = sizeof(arguments) - 1;
    assert(gg_event_from_process(&process, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 1);

    strcpy(memory.comm, "jit");
    assert(gg_event_from_memory(&memory, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 1);

    strcpy(network.comm, "curl");
    assert(inet_pton(AF_INET, "10.1.2.3", network.address) == 1);
    assert(gg_event_from_network(&network, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, record_match, &matches) == 1);
    assert(matches.count == 7);
    assert(engine.totals.suppressed == 2);
    assert(engine.totals.unavailable > 0);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

int main(void)
{
    test_file_paths();
    test_process_memory_and_network_views();
    test_standalone_matches_and_cooldown();
    puts("PASS: event views, standalone evaluation, evidence, and cooldown");
    return 0;
}
