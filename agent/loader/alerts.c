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
    if (!value->available)
        return;
    printf(" %s=[%.*s]", name, (int)value->string.size,
           (const char *)value->string.data);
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
