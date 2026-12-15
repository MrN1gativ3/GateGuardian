#include "rule_event.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

struct count { size_t value; size_t steps; };

static void count_match(const struct gg_rule_match *match, void *opaque)
{
    struct count *count = opaque;
    assert(match->sequence_step_count == (count->steps ? count->steps : 3));
    count->value++;
}

static struct gg_rule_image *compile_source(const char *source)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("sequence.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    return image;
}

static struct gg_rule_image *compile_sequence(void)
{
    static const char source[] =
        "version 1; rule TEMP_EXEC_NETWORK {"
        " Metadata { id \"GGR-CORR-0001\"; author \"GateGuardian\"; severity critical; confidence high; mitre [\"T1105\", \"T1059\"]; }"
        " Match file { file.path = \"/tmp/*\"; operation = \"create\"; }"
        " Next process { process.path = \"/tmp/*\"; operation = \"exec\"; }"
        " Next network { operation = \"connect\"; }"
        " Action { alert; } }";
    return compile_source(source);
}

static void string_value(struct gg_event_view *event, enum gg_field_id field,
                         const char *value, enum gg_value_type type)
{
    event->values[field] = (struct gg_event_value){
        .type = type, .available = true,
        .string = {(const uint8_t *)value, strlen(value)},
    };
}

static void object_value(struct gg_event_view *event, enum gg_field_id field,
                         uint64_t first, uint64_t second,
                         enum gg_value_type type)
{
    event->values[field] = (struct gg_event_value){
        .type = type, .available = true, .object = {first, second},
    };
}

static void base_event(struct gg_event_view *event, enum gg_source_kind source,
                       uint64_t timestamp, const char *operation)
{
    memset(event, 0, sizeof(*event));
    event->source = source;
    event->timestamp = timestamp;
    string_value(event, GG_FIELD_EVENT_OPERATION, operation, GG_VALUE_STRING);
}

static void test_all_next_stages_and_private_correlation(void)
{
    struct gg_rule_image *image = compile_sequence();
    struct gg_engine engine;
    struct gg_event_view event;
    struct count count = {0};
    assert(gg_engine_init(&engine, image) == 0);

    base_event(&event, GG_SOURCE_FILE, 1, "create");
    string_value(&event, GG_FIELD_FILE_FULL_PATH, "/tmp/payload", GG_VALUE_PATH);
    object_value(&event, GG_FIELD_FILE, 7, 20, GG_VALUE_FILE_OBJECT);
    object_value(&event, GG_FIELD_ACTOR, 10, 100, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);

    base_event(&event, GG_SOURCE_PROCESS, 2, "exec");
    string_value(&event, GG_FIELD_PROCESS_PATH, "/tmp/payload", GG_VALUE_PATH);
    object_value(&event, GG_FIELD_EXECUTABLE, 7, 20, GG_VALUE_FILE_OBJECT);
    object_value(&event, GG_FIELD_ACTOR, 20, 200, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);

    /* An unrelated connection cannot complete the chain. */
    base_event(&event, GG_SOURCE_NETWORK, 3, "connect");
    object_value(&event, GG_FIELD_ACTOR, 30, 300, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);
    assert(count.value == 0);

    base_event(&event, GG_SOURCE_NETWORK, 4, "connect");
    object_value(&event, GG_FIELD_ACTOR, 20, 200, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 1);
    assert(count.value == 1);

    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_missing_stage_does_not_complete_or_contaminate(void)
{
    struct gg_rule_image *image = compile_sequence();
    struct gg_engine engine;
    struct gg_event_view event;
    struct count count = {0};
    assert(gg_engine_init(&engine, image) == 0);

    /* The network event cannot skip the required process stage. */
    base_event(&event, GG_SOURCE_FILE, 10, "create");
    string_value(&event, GG_FIELD_FILE_FULL_PATH, "/tmp/dropped-stage", GG_VALUE_PATH);
    object_value(&event, GG_FIELD_FILE, 8, 80, GG_VALUE_FILE_OBJECT);
    object_value(&event, GG_FIELD_ACTOR, 11, 110, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);

    base_event(&event, GG_SOURCE_NETWORK, 11, "connect");
    object_value(&event, GG_FIELD_ACTOR, 11, 110, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);
    assert(count.value == 0);

    /* A matching process/network pair for another file cannot borrow stage one. */
    base_event(&event, GG_SOURCE_PROCESS, 12, "exec");
    string_value(&event, GG_FIELD_PROCESS_PATH, "/tmp/unrelated", GG_VALUE_PATH);
    object_value(&event, GG_FIELD_EXECUTABLE, 9, 90, GG_VALUE_FILE_OBJECT);
    object_value(&event, GG_FIELD_ACTOR, 30, 300, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);

    base_event(&event, GG_SOURCE_NETWORK, 13, "connect");
    object_value(&event, GG_FIELD_ACTOR, 30, 300, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);
    assert(count.value == 0);

    /* The original stage can still complete once its related events arrive. */
    base_event(&event, GG_SOURCE_PROCESS, 14, "exec");
    string_value(&event, GG_FIELD_PROCESS_PATH, "/tmp/dropped-stage", GG_VALUE_PATH);
    object_value(&event, GG_FIELD_EXECUTABLE, 8, 80, GG_VALUE_FILE_OBJECT);
    object_value(&event, GG_FIELD_ACTOR, 40, 400, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);

    base_event(&event, GG_SOURCE_NETWORK, 15, "connect");
    object_value(&event, GG_FIELD_ACTOR, 40, 400, GG_VALUE_PROCESS_OBJECT);
    assert(gg_engine_observe(&engine, &event, count_match, &count) == 1);
    assert(count.value == 1);

    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
}

static void test_sensor_pairs(void)
{
    static const struct {
        enum gg_source_kind source;
        const char *name, *first, *next;
    } sensors[] = {
        {GG_SOURCE_FILE, "file", "create", "write"},
        {GG_SOURCE_PROCESS, "process", "fork", "exec"},
        {GG_SOURCE_NETWORK, "network", "bind", "connect"},
    };
    for (size_t a = 0; a < 3; a++) {
        for (size_t b = 0; b < 3; b++) {
            char source[1024];
            snprintf(source, sizeof(source),
                     "version 1; rule PAIR { Metadata { id \"GGR-TEST-0001\";"
                     " author \"Test\"; severity low; confidence high; mitre []; }"
                     " Match %s { operation = \"%s\"; %s }"
                     " Next %s { operation = \"%s\"; } Action { alert; } }",
                     sensors[a].name, sensors[a].first,
                     a == 0 ? "process.command_line = \"*--fixture*\";" : "",
                     sensors[b].name, sensors[b].next);
            struct gg_rule_image *image = compile_source(source);
            struct gg_engine engine;
            struct gg_event_view event;
            struct count count = {.steps = 2};
            assert(!gg_engine_init(&engine, image));

            base_event(&event, sensors[a].source, 1, sensors[a].first);
            object_value(&event, GG_FIELD_ACTOR, 10, 100, GG_VALUE_PROCESS_OBJECT);
            if (a == 0) {
                object_value(&event, GG_FIELD_FILE, 7, 20, GG_VALUE_FILE_OBJECT);
                assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);
                string_value(&event, GG_FIELD_PROCESS_COMMAND_LINE,
                             "writer --fixture", GG_VALUE_STRING);
            }
            assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);

            base_event(&event, sensors[b].source, 2, sensors[b].next);
            object_value(&event, GG_FIELD_ACTOR, 11, 110, GG_VALUE_PROCESS_OBJECT);
            if (b == 0)
                object_value(&event, GG_FIELD_FILE, 7, 21, GG_VALUE_FILE_OBJECT);
            assert(gg_engine_observe(&engine, &event, count_match, &count) == 0);
            assert(count.value == 0);

            event.timestamp++;
            if (a == 0 && b == 0)
                object_value(&event, GG_FIELD_FILE, 7, 20, GG_VALUE_FILE_OBJECT);
            else
                object_value(&event, GG_FIELD_ACTOR, 10, 100, GG_VALUE_PROCESS_OBJECT);
            assert(gg_engine_observe(&engine, &event, count_match, &count) == 1);
            assert(count.value == 1);

            gg_engine_destroy(&engine);
            gg_rule_image_free(image);
        }
    }
}

int main(void)
{
    test_all_next_stages_and_private_correlation();
    test_missing_stage_does_not_complete_or_contaminate();
    test_sensor_pairs();
    struct gg_rule_image *image = compile_sequence();
    struct gg_engine engine;
    struct gg_event_view event;
    struct count count = {0};
    assert(!gg_engine_init(&engine, image));
    for (uint64_t i = 1; i <= GG_SEQUENCE_PER_RULE_CAPACITY + 1; i++) {
        base_event(&event, GG_SOURCE_FILE, i, "create");
        string_value(&event, GG_FIELD_FILE_FULL_PATH, "/tmp/fixture", GG_VALUE_PATH);
        object_value(&event, GG_FIELD_FILE, 7, i, GG_VALUE_FILE_OBJECT);
        assert(!gg_engine_observe(&engine, &event, count_match, &count));
    }
    assert(engine.totals.sequence_evicted == 1);
    assert(engine.sequence_evictions_by_stage[0][0] == 1);
    assert(engine.sequence_evictions_by_stage[0][1] == 0);
    gg_engine_destroy(&engine);
    gg_rule_image_free(image);
    puts("PASS: ordered mandatory Next stages, dropped stages, and private correlation");
    return 0;
}
