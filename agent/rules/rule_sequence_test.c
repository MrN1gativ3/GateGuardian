#include "rule_event.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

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

int main(void)
{
    test_reverse_delivery();
    test_identity_and_window();
    test_per_rule_capacity();
    puts("PASS: bounded out-of-order sequence correlation, expiry, and eviction");
    return 0;
}
