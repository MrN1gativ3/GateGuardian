#include "rule_event.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

struct count { size_t value; };

static void count_match(const struct gg_rule_match *match, void *opaque)
{
    struct count *count = opaque;
    assert(match->sequence_step_count == 3);
    count->value++;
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
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    assert(gg_rules_parse("sequence.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    return image;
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

int main(void)
{
    test_all_next_stages_and_private_correlation();
    test_missing_stage_does_not_complete_or_contaminate();
    puts("PASS: ordered mandatory Next stages, dropped stages, and private correlation");
    return 0;
}
