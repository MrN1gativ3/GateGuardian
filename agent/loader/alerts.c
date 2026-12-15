#include "alerts.h"
#include "../rules/rule_runtime.h"

#include <inttypes.h>
#include <stdio.h>

static const char *severity_name(enum gg_severity severity)
{
    static const char *const names[] = {
        "info", "low", "medium", "high", "critical",
    };
    return severity <= GG_SEVERITY_CRITICAL ? names[severity] : "unknown";
}

static const char *confidence_name(enum gg_confidence confidence)
{
    static const char *const names[] = {"low", "medium", "high"};
    return confidence <= GG_CONFIDENCE_HIGH ? names[confidence] : "unknown";
}

static void print_rule_string(const char *name,
                              const struct gg_event_value *value)
{
    /* set_path() tags paths as GG_VALUE_PATH but stores them in the same
     * union member, so both forms print here. */
    if (!value->available ||
        (value->type != GG_VALUE_STRING && value->type != GG_VALUE_PATH))
        return;
    printf(" %s=[%.*s]", name, (int)value->string.size,
           (const char *)value->string.data);
}

static void print_rule_integer(const char *name,
                               const struct gg_event_value *value)
{
    if (!value->available || value->type != GG_VALUE_INTEGER)
        return;
    printf(" %s=[%" PRId64 "]", name, value->integer);
}

void emit_rule_match(const struct gg_rule_match *match, void *context)
{
    const struct gg_event_view *event;
    const struct gg_rule_runtime *runtime = context;
    const struct gg_event_value *actor;
    const char *record_type;
    size_t step;

    if (!match || !match->event)
        return;
    event = match->event;
    record_type = (match->actions & GG_ACTION_ALERT) ? "ALERT" : "RULE_MATCH";
    printf("%s RULE=[%.*s] RULE_ID=[%.*s] SEVERITY=[%s] CONFIDENCE=[%s] "
           "AUTHOR=[%.*s] ACTION_ALERT=[%u] ACTION_BLOCK=[%u] "
           "MONOTONIC_NS=[%" PRIu64 "]",
           record_type,
           (int)match->identifier_size, (const char *)match->identifier,
           (int)match->metadata_id_size, (const char *)match->metadata_id,
           severity_name(match->severity), confidence_name(match->confidence),
           (int)match->author_size, (const char *)match->author,
           !!(match->actions & GG_ACTION_ALERT),
           !!(match->actions & GG_ACTION_BLOCK),
           event->timestamp);
    if (match->mitre_size)
        printf(" MITRE=[%.*s]", (int)match->mitre_size, (const char *)match->mitre);
    if (runtime) {
        size_t index;
        printf(" PACK_REVISION=[%" PRIu64 "] PACK_HASH=[", runtime->revision);
        for (index = 0; index < sizeof(runtime->source_hash); index++)
            printf("%02x", runtime->source_hash[index]);
        putchar(']');
    }
    print_rule_string("SOURCE", &event->values[GG_FIELD_EVENT_SOURCE]);
    print_rule_string("OPERATION", &event->values[GG_FIELD_EVENT_OPERATION]);
    print_rule_string("OUTCOME", &event->values[GG_FIELD_EVENT_OUTCOME]);
    print_rule_string("COMM", &event->values[GG_FIELD_PROCESS_NAME]);
    actor = &event->values[GG_FIELD_ACTOR];
    if (actor->available)
        printf(" TGID=[%" PRIu64 "] PROCESS_START_NS=[%" PRIu64 "]",
               actor->object.first, actor->object.second);
    /* Forensic context. Everything an analyst needs to judge a false positive
     * without going back to the host: what ran, how it was invoked, who ran it,
     * and which file it touched. Absent fields are skipped per event, so a
     * network alert carries no process noise and a file alert carries no
     * command line. */
    print_rule_string("PROCESS_PATH", &event->values[GG_FIELD_PROCESS_PATH]);
    print_rule_string("PROCESS_EXE", &event->values[GG_FIELD_PROCESS_EXECUTABLE_PATH]);
    print_rule_string("PROCESS_EXE_NAME", &event->values[GG_FIELD_PROCESS_EXECUTABLE_NAME]);
    print_rule_string("COMMAND_LINE", &event->values[GG_FIELD_PROCESS_COMMAND_LINE]);
    if (event->values[GG_FIELD_PROCESS_ARGUMENTS_TRUNCATED].available)
        printf(" ARGS_TRUNCATED=[%u]",
               (unsigned)event->values[GG_FIELD_PROCESS_ARGUMENTS_TRUNCATED].boolean);
    print_rule_string("PARENT_COMM", &event->values[GG_FIELD_PROCESS_PARENT_NAME]);
    print_rule_string("PARENT_PATH", &event->values[GG_FIELD_PROCESS_PARENT_PATH]);
    print_rule_string("USER", &event->values[GG_FIELD_PROCESS_USER_NAME]);
    print_rule_integer("UID", &event->values[GG_FIELD_PROCESS_UID]);
    print_rule_integer("GID", &event->values[GG_FIELD_PROCESS_GID]);
    print_rule_integer("EUID", &event->values[GG_FIELD_PROCESS_EUID]);
    print_rule_string("FILE", &event->values[GG_FIELD_FILE_FULL_PATH]);
    print_rule_string("FILE_NAME", &event->values[GG_FIELD_FILE_NAME]);
    print_rule_string("FILE_DIR", &event->values[GG_FIELD_FILE_DIRECTORY]);
    print_rule_string("FILE_OWNER", &event->values[GG_FIELD_FILE_OWNER_NAME]);
    print_rule_string("FILE_TYPE", &event->values[GG_FIELD_FILE_TYPE]);
    print_rule_string("LINK_TARGET", &event->values[GG_FIELD_FILE_LINK_TARGET]);
    print_rule_integer("FILE_MODE", &event->values[GG_FIELD_FILE_MODE]);
    if (event->values[GG_FIELD_FILE_EXECUTABLE].available)
        printf(" FILE_EXECUTABLE=[%u]",
               (unsigned)event->values[GG_FIELD_FILE_EXECUTABLE].boolean);
    print_rule_string("NETWORK_PROTOCOL", &event->values[GG_FIELD_NETWORK_PROTOCOL]);
    print_rule_string("SRC_IP", &event->values[GG_FIELD_NETWORK_SOURCE_IP]);
    print_rule_integer("SRC_PORT", &event->values[GG_FIELD_NETWORK_SOURCE_PORT]);
    print_rule_string("DST_IP", &event->values[GG_FIELD_NETWORK_DESTINATION_IP]);
    print_rule_integer("DST_PORT", &event->values[GG_FIELD_NETWORK_DESTINATION_PORT]);
    /* The two properties that most often explain an odd process path. */
    if (event->values[GG_FIELD_PROCESS_EXECUTABLE_MEMORY_BACKED].available &&
        event->values[GG_FIELD_PROCESS_EXECUTABLE_MEMORY_BACKED].boolean)
        printf(" INDICATOR=[anonymous-memory-exec]");
    else if (event->values[GG_FIELD_PROCESS_EXECUTABLE_UNLINKED].available &&
             event->values[GG_FIELD_PROCESS_EXECUTABLE_UNLINKED].boolean)
        printf(" INDICATOR=[unlinked-exec]");
    if (match->sequence_step_count) {
        printf(" SEQUENCE_STEPS=[%zu]", match->sequence_step_count);
        for (step = 0; step < match->sequence_step_count; step++)
            printf(" STEP_%zu_NS=[%" PRIu64 "]", step + 1,
                   match->sequence_timestamps[step]);
    }
    printf(" EVIDENCE_COUNT=[%zu]", match->condition_count);
    for (step = 0; step < match->condition_count; step++)
        printf(" EVIDENCE_%zu=[%u:%u]", step + 1,
               match->conditions[step].line, match->conditions[step].column);
    putchar('\n');
    /* Alerts must reach a local forwarder immediately even while ordinary
     * high-volume telemetry remains block-buffered. */
    fflush(stdout);
}
