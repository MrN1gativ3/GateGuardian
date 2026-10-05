#include "rule_event.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

struct match_count {
    size_t value;
    uint64_t timestamps[GG_MAX_RULE_STEPS];
};

static void count_match(const struct gg_rule_match *match, void *opaque)
{
    struct match_count *count = opaque;
    assert(match->identifier_size == strlen("file_exec_connect"));
    assert(memcmp(match->identifier, "file_exec_connect",
                  match->identifier_size) == 0);
    assert(match->sequence_step_count == 3);
    assert(match->condition_count == 5);
    assert(match->conditions[0].line > 0);
    memcpy(count->timestamps, match->sequence_timestamps,
           sizeof(count->timestamps));
    count->value++;
}

static struct gg_rule_image *compile_sequence(void)
{
    static const char source[] =
        "version 1; rule file_exec_connect {"
        " author \"GateGuardian\"; created \"2026-10-05\";"
        " modified \"2026-10-05\"; severity high; confidence high;"
        " sequence within 30s {"
        "  changed: file where operation == \"write\";"
        "  executed: process where operation == \"exec\""
        "   and executable == $changed.file;"
        "  connected: network where operation == \"connect\""
        "   and actor == $executed.actor; } }";
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("sequence.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    return image;
}

static struct gg_rule_image *compile_same_sensor_sequence(void)
{
    static const char source[] =
        "version 1; rule same_actor_exec {"
        " author \"GateGuardian\"; created \"2026-10-05\";"
        " modified \"2026-10-05\"; severity medium; confidence high;"
        " sequence within 30s {"
        "  first: process where operation == \"exec\";"
        "  second: process where operation == \"exec\""
        "   and actor == $first.actor; } }";
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("same.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    return image;
}

static struct gg_rule_image *compile_many_sequences(void)
{
    char source[16384] = "version 1;";
    size_t used = strlen(source), index;
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;

    for (index = 0; index < 17; index++) {
        int written = snprintf(source + used, sizeof(source) - used,
            " rule capacity_%zu { author \"GateGuardian\";"
            " created \"2026-10-05\"; modified \"2026-10-05\";"
            " severity low; confidence high; sequence within 30s {"
            " changed: file where operation == \"write\";"
            " executed: process where operation == \"exec\""
            " and executable == $changed.file; } }", index);
        assert(written > 0 && (size_t)written < sizeof(source) - used);
        used += (size_t)written;
    }
    assert(gg_rules_parse("capacity.ggr", (const uint8_t *)source, used,
                          &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    return image;
}

static struct gg_rule_image *compile_memory_write_sequence(void)
{
    static const char source[] =
        "version 1; rule executable_memory_then_write {"
        " author \"GateGuardian\"; created \"2026-10-05\";"
        " modified \"2026-10-05\"; severity high; confidence high;"
        " sequence within 10s {"
        " executable: process where operation == \"mprotect\""
        "  and memory.execute == true;"
        " write: process where operation == \"process_vm_write\""
        "  and actor == $executable.actor; } }";
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("memory-write.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    return image;
}

static void count_any_match(const struct gg_rule_match *match, void *opaque)
{
    struct match_count *count = opaque;
    assert(match->sequence_step_count == 2);
    count->value++;
}

static void process_view(struct gg_event_view *view, uint64_t timestamp,
                         uint64_t tgid, uint64_t start_ns)
{
    static const uint8_t operation[] = "exec";
    memset(view, 0, sizeof(*view));
    view->timestamp = timestamp;
    view->source = GG_SOURCE_PROCESS;
    view->values[GG_FIELD_EVENT_OPERATION] = (struct gg_event_value){
        .type = GG_VALUE_STRING, .available = true,
        .string = {operation, sizeof(operation) - 1},
    };
    view->values[GG_FIELD_ACTOR] = (struct gg_event_value){
        .type = GG_VALUE_PROCESS_OBJECT, .available = true,
        .object = {tgid, start_ns},
    };
}

static void test_reverse_delivery(void)
{
    struct gg_rule_image *image = compile_sequence();
    struct gg_engine engine;
    struct match_count count = {0};
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct file_event file = {
        .timestamp = 10000000000ULL, .process_start_ns = 1, .tgid = 10,
        .type = FILE_WRITE, .dev = 7, .inode = 9,
    };
    struct process_event process = {
        .timestamp = 20000000000ULL, .process_start_ns = 2, .tgid = 20,
        .type = PROCESS_EXEC, .executable_dev = 7, .executable_inode = 9,
    };
    struct network_event network = {
        .timestamp = 30000000000ULL, .process_start_ns = 2, .tgid = 20,
        .type = NETWORK_CONNECT, .address_family = AF_INET,
        .port = htons(443), .syscall_ret = 0,
    };

    strcpy(file.path, "/tmp/payload");
    strcpy(file.file_name, "payload");
    strcpy(process.comm, "payload");
    strcpy(process.filename, "/tmp/payload");
    strcpy(process.executable_name, "payload");
    strcpy(network.comm, "payload");
    assert(inet_pton(AF_INET, "192.0.2.1", network.address) == 1);
    assert(gg_engine_init(&engine, image) == 0);

    assert(gg_event_from_network(&network, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    assert(gg_event_from_file(&file, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    assert(gg_event_from_process(&process, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 1);
    assert(count.value == 1);
    assert(count.timestamps[0] == file.timestamp);
    assert(count.timestamps[1] == process.timestamp);
    assert(count.timestamps[2] == network.timestamp);

    /* Replaying identical evidence must not create another sequence. */
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    assert(count.value == 1);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_identity_and_window(void)
{
    struct gg_rule_image *image = compile_sequence();
    struct gg_engine engine;
    struct match_count count = {0};
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct file_event file = {
        .timestamp = 10000000000ULL, .type = FILE_WRITE,
        .process_start_ns = 1, .tgid = 10, .dev = 7, .inode = 9,
    };
    struct process_event process = {
        .timestamp = 20000000000ULL, .type = PROCESS_EXEC,
        .process_start_ns = 2, .tgid = 20,
        .executable_dev = 7, .executable_inode = 10,
    };
    struct network_event network = {
        .timestamp = 41000000000ULL, .type = NETWORK_CONNECT,
        .process_start_ns = 2, .tgid = 20, .address_family = AF_INET,
        .port = htons(443), .syscall_ret = 0,
    };

    strcpy(file.path, "/tmp/payload");
    strcpy(file.file_name, "payload");
    strcpy(process.filename, "/tmp/other");
    strcpy(network.comm, "payload");
    assert(inet_pton(AF_INET, "192.0.2.1", network.address) == 1);
    assert(gg_engine_init(&engine, image) == 0);
    assert(gg_event_from_file(&file, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    assert(gg_event_from_process(&process, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    assert(gg_event_from_network(&network, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    assert(count.value == 0);
    assert(engine.totals.sequence_expired > 0);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_per_rule_capacity(void)
{
    struct gg_rule_image *image = compile_sequence();
    struct gg_engine engine;
    struct match_count count = {0};
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct file_event file = {
        .type = FILE_WRITE, .process_start_ns = 1, .tgid = 10, .dev = 7,
    };
    size_t index;

    strcpy(file.path, "/tmp/payload");
    strcpy(file.file_name, "payload");
    assert(gg_engine_init(&engine, image) == 0);
    for (index = 0; index <= GG_SEQUENCE_PER_RULE_CAPACITY; index++) {
        file.timestamp = 10000000000ULL + index;
        file.inode = index + 1;
        assert(gg_event_from_file(&file, &view, &scratch) == 0);
        assert(gg_engine_observe(&engine, &view, count_match, &count) == 0);
    }
    assert(engine.totals.sequence_evicted == 1);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_same_sensor_requires_distinct_events(void)
{
    struct gg_rule_image *image = compile_same_sensor_sequence();
    struct gg_engine engine;
    struct gg_event_view view;
    struct match_count count = {0};

    assert(gg_engine_init(&engine, image) == 0);
    process_view(&view, 10000000000ULL, 20, 2);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    assert(count.value == 0);
    process_view(&view, 11000000000ULL, 20, 2);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 1);
    assert(count.value == 1);

    /* Replayed evidence is retained safely but alert cooldown still applies. */
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    assert(count.value == 1);
    assert(engine.totals.suppressed > 0);

    /* Suppression does not stop sequence state from progressing. */
    process_view(&view, 50000000000ULL, 20, 2);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    process_view(&view, 51000000000ULL, 20, 2);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 1);
    assert(count.value == 2);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_identity_reuse_and_missing_object(void)
{
    struct gg_rule_image *image = compile_same_sensor_sequence();
    struct gg_engine engine;
    struct gg_event_view view;
    struct match_count count = {0};

    assert(gg_engine_init(&engine, image) == 0);
    process_view(&view, 10000000000ULL, 20, 2);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    /* Reused numeric process ID has a different process-start identity. */
    process_view(&view, 11000000000ULL, 20, 3);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    process_view(&view, 12000000000ULL, 20, 2);
    view.values[GG_FIELD_ACTOR].available = false;
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    assert(count.value == 0);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_global_capacity(void)
{
    struct gg_rule_image *image = compile_many_sequences();
    struct gg_engine engine;
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct match_count count = {0};
    struct file_event file = {
        .type = FILE_WRITE, .process_start_ns = 1, .tgid = 10, .dev = 7,
    };
    size_t index;

    strcpy(file.path, "/tmp/payload");
    strcpy(file.file_name, "payload");
    assert(gg_engine_init(&engine, image) == 0);
    for (index = 0; index < 121; index++) {
        file.timestamp = 10000000000ULL + index;
        file.inode = index + 1;
        assert(gg_event_from_file(&file, &view, &scratch) == 0);
        assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    }
    assert(engine.totals.sequence_evicted > 0);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_memory_then_process_write(void)
{
    struct gg_rule_image *image = compile_memory_write_sequence();
    struct gg_engine engine;
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct match_count count = {0};
    struct process_memory_event memory = {
        .timestamp = 10000000000ULL, .process_start_ns = 2, .tgid = 20,
        .type = PROCESS_MPROTECT, .requested_prot = PROT_READ | PROT_EXEC,
        .address = 0x1000, .length = 4096, .syscall_ret = 0,
    };
    struct process_event write = {
        .timestamp = 15000000000ULL, .process_start_ns = 2, .tgid = 20,
        .type = PROCESS_VM_WRITE, .syscall_ret = 16,
    };

    strcpy(memory.comm, "worker");
    strcpy(write.comm, "worker");
    assert(gg_engine_init(&engine, image) == 0);
    assert(gg_event_from_process(&write, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 0);
    assert(gg_event_from_memory(&memory, &view, &scratch) == 0);
    assert(gg_engine_observe(&engine, &view, count_any_match, &count) == 1);
    assert(count.value == 1);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

int main(void)
{
    test_reverse_delivery();
    test_identity_and_window();
    test_per_rule_capacity();
    test_same_sensor_requires_distinct_events();
    test_identity_reuse_and_missing_object();
    test_global_capacity();
    test_memory_then_process_write();
    puts("PASS: bounded cross/same-sensor sequences, expiry, identity, and eviction");
    return 0;
}
