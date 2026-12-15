#include "rule_event.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct matches {
    size_t count;
    uint8_t actions;
    char id[64];
    char mitre[64];
};

static void record(const struct gg_rule_match *match, void *opaque)
{
    struct matches *matches = opaque;
    matches->count++;
    matches->actions = match->actions;
    assert(match->metadata_id_size < sizeof(matches->id));
    memcpy(matches->id, match->metadata_id, match->metadata_id_size);
    matches->id[match->metadata_id_size] = 0;
    assert(match->mitre_size < sizeof(matches->mitre));
    if (match->mitre_size)
        memcpy(matches->mitre, match->mitre, match->mitre_size);
    matches->mitre[match->mitre_size] = 0;
}

static struct gg_rule_image *compile_rules(const char *source)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("engine.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    if (gg_rules_compile(syntax, &image, &diagnostics)) {
        fprintf(stderr, "%s\n", diagnostics.items[0].message);
        assert(0);
    }
    gg_syntax_pack_free(syntax);
    return image;
}

static void set_string(struct gg_event_view *event, enum gg_field_id field,
                       const char *value, enum gg_value_type type)
{
    event->values[field] = (struct gg_event_value){
        .type = type, .available = true,
        .string = {(const uint8_t *)value, strlen(value)},
    };
}

static void set_object(struct gg_event_view *event, enum gg_field_id field,
                       uint64_t first, uint64_t second,
                       enum gg_value_type type)
{
    event->values[field] = (struct gg_event_value){
        .type = type, .available = true, .object = {first, second},
    };
}

static void file_event(struct gg_event_view *event, uint64_t timestamp,
                       const char *operation, const char *path,
                       uint64_t inode)
{
    memset(event, 0, sizeof(*event));
    event->source = GG_SOURCE_FILE;
    event->timestamp = timestamp;
    set_string(event, GG_FIELD_EVENT_OPERATION, operation, GG_VALUE_STRING);
    set_string(event, GG_FIELD_FILE_FULL_PATH, path, GG_VALUE_PATH);
    set_string(event, GG_FIELD_FILE_NAME, "payload.sh", GG_VALUE_STRING);
    set_string(event, GG_FIELD_PROCESS_NAME, "bash", GG_VALUE_STRING);
    set_object(event, GG_FIELD_ACTOR, 10, 100, GG_VALUE_PROCESS_OBJECT);
    set_object(event, GG_FIELD_FILE, 7, inode, GG_VALUE_FILE_OBJECT);
}

static void test_match_or_and_exclude(void)
{
    static const char source[] =
        "version 1; rule FILE_RULE {"
        " Metadata { id \"GGR-FILE-0001\"; author \"GateGuardian\"; severity high; confidence high; mitre [\"T1059.004\", \"T1105\"]; }"
        " Match file { file.name = [\"*.sh\", \"*.py\"]; file.path = \"/tmp/*\"; operation = [\"create\", \"write\"]; }"
        " Exclude file { process.name = \"trusted\"; process.path = \"/opt/trusted\"; }"
        " Action { alert; } }";
    struct gg_rule_image *image = compile_rules(source);
    struct gg_engine engine;
    struct gg_event_view event;
    struct matches matches = {0};
    assert(gg_engine_init(&engine, image) == 0);

    file_event(&event, 1, "create", "/tmp/nested/payload.sh", 20);
    /* Missing exclusion context cannot suppress a positive match. */
    assert(gg_engine_observe(&engine, &event, record, &matches) == 1);
    assert(matches.count == 1);
    assert(matches.actions == GG_ACTION_ALERT);
    assert(strcmp(matches.id, "GGR-FILE-0001") == 0);
    assert(strcmp(matches.mitre, "T1059.004,T1105") == 0);

    file_event(&event, 40000000000ULL, "write", "/tmp/payload.sh", 21);
    set_string(&event, GG_FIELD_PROCESS_NAME, "trusted", GG_VALUE_STRING);
    set_string(&event, GG_FIELD_PROCESS_PATH, "/opt/trusted", GG_VALUE_PATH);
    assert(gg_engine_observe(&engine, &event, record, &matches) == 0);
    assert(matches.count == 1);

    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_public_event_fields(void)
{
    struct gg_event_scratch scratch;
    struct gg_event_view view;
    struct gg_event_value value;
    struct file_event file = {
        .timestamp = 1, .process_start_ns = 2, .tgid = 10,
        .uid = 1000, .type = FILE_WRITE, .inode = 20, .dev = 7,
        .mode = 0755, .owner_uid = 0, .owner_valid = 1,
    };
    struct process_event process = {
        .timestamp = 2, .process_start_ns = 3, .parent_start_ns = 1,
        .tgid = 11, .ppid = 1, .uid = 0, .type = PROCESS_EXEC,
    };
    struct network_event network = {
        .timestamp = 3, .process_start_ns = 3, .tgid = 11,
        .uid = 0, .type = NETWORK_CONNECT, .address_family = AF_INET,
        .port = htons(443), .protocol = IPPROTO_TCP,
    };

    strcpy(file.path, "/tmp/payload");
    strcpy(file.file_name, "payload");
    strcpy(file.comm, "writer");
    assert(gg_event_from_file(&file, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_FILE_OWNER_NAME, &value));
    assert(value.string.size == 1 && value.string.data[0] == '0');

    strcpy(process.comm, "bash");
    strcpy(process.parent_comm, "systemd");
    strcpy(process.filename, "/usr/bin/bash");
    strcpy(process.executable_name, "bash");
    assert(gg_event_from_process(&process, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_PROCESS_PATH, &value));
    assert(gg_event_get(&view, GG_FIELD_PROCESS_PARENT_NAME, &value));
    assert(gg_event_get(&view, GG_FIELD_PROCESS_USER_NAME, &value));
    process.type = PROCESS_EXEC_BLOCKED;
    assert(gg_event_from_process(&process, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_EVENT_OPERATION, &value));
    assert(value.string.size == 4 &&
           memcmp(value.string.data, "exec", value.string.size) == 0);
    process.type = PROCESS_EXEC;
    {
        static const uint8_t parent_name[] = "systemd";
        static const uint8_t parent_path[] = "/usr/lib/systemd/systemd";
        struct gg_process_context context = {
            .parent_name = {parent_name, sizeof(parent_name) - 1},
            .parent_path = {parent_path, sizeof(parent_path) - 1},
        };
        gg_event_apply_process_context(&view, &context);
        assert(gg_event_get(&view, GG_FIELD_PROCESS_PARENT_PATH, &value));
        assert(value.string.size == sizeof(parent_path) - 1);
    }

    strcpy(network.comm, "curl");
    assert(inet_pton(AF_INET, "10.10.10.4", network.address) == 1);
    assert(gg_event_from_network(&network, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_NETWORK_DESTINATION_IP, &value));
    assert(value.string.size == strlen("10.10.10.4"));
    assert(gg_event_get(&view, GG_FIELD_NETWORK_DESTINATION_PORT, &value));
    assert(value.integer == 443);
    assert(gg_event_get(&view, GG_FIELD_NETWORK_PROTOCOL, &value));
    assert(value.string.size == 3 && !memcmp(value.string.data, "tcp", 3));

    network.type = NETWORK_ACCEPT;
    network.capture_errors = NETWORK_ADDRESS_NOT_REQUESTED;
    assert(gg_event_from_network(&network, &view, &scratch) == 0);
    assert(gg_event_get(&view, GG_FIELD_NETWORK_PROTOCOL, &value));
    assert(value.string.size == 3 && !memcmp(value.string.data, "tcp", 3));
    assert(!gg_event_get(&view, GG_FIELD_NETWORK_ADDRESS, &value));
}

static void test_operation_all_same_object(void)
{
    static const char source[] =
        "version 1; rule WRITE_SET {"
        " Metadata { id \"GGR-FILE-0002\"; author \"GateGuardian\"; severity medium; confidence high; mitre []; }"
        " Match file { file.path = \"/tmp/*\"; operation = [\"create\" && \"write\"]; }"
        " Action { alert; } }";
    struct gg_rule_image *image = compile_rules(source);
    struct gg_engine engine;
    struct gg_event_view event;
    struct matches matches = {0};
    assert(gg_engine_init(&engine, image) == 0);

    file_event(&event, 1, "write", "/tmp/payload.sh", 20);
    assert(gg_engine_observe(&engine, &event, record, &matches) == 0);
    file_event(&event, 2, "create", "/tmp/other.sh", 21);
    assert(gg_engine_observe(&engine, &event, record, &matches) == 0);
    file_event(&event, 3, "create", "/tmp/payload.sh", 20);
    assert(gg_engine_observe(&engine, &event, record, &matches) == 1);
    assert(matches.count == 1);

    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

int main(void)
{
    test_public_event_fields();
    test_match_or_and_exclude();
    test_operation_all_same_object();
    puts("PASS: GGR matching, exclusions, actions, wildcards, and operation sets");
    return 0;
}
