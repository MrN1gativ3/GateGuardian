#include "alerts.h"
#include "../rules/rule_runtime.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    static const uint8_t identifier[] = "sample_rule";
    static const uint8_t metadata_id[] = "GGR-TEST-0001";
    static const uint8_t author[] = "Example";
    static const uint8_t operation[] = "exec";
    static const uint8_t outcome[] = "success";
    struct gg_event_view event = {.timestamp = 42, .source = GG_SOURCE_PROCESS};
    struct gg_rule_match match = {
        .identifier = identifier, .identifier_size = sizeof(identifier) - 1,
        .metadata_id = metadata_id,
        .metadata_id_size = sizeof(metadata_id) - 1,
        .author = author, .author_size = sizeof(author) - 1,
        .severity = GG_SEVERITY_HIGH, .confidence = GG_CONFIDENCE_MEDIUM,
        .actions = GG_ACTION_ALERT,
        .event = &event,
        .condition_count = 1,
        .conditions = {{.line = 9, .column = 4}},
    };
    struct gg_rule_runtime runtime = {.revision = 7, .source_hash = {0xab}};
    FILE *capture = tmpfile();
    int saved_stdout;
    char output[1024] = {0};

    event.values[GG_FIELD_EVENT_OPERATION] = (struct gg_event_value){
        .type = GG_VALUE_STRING, .available = true,
        .string = {operation, sizeof(operation) - 1},
    };
    event.values[GG_FIELD_EVENT_OUTCOME] = (struct gg_event_value){
        .type = GG_VALUE_STRING, .available = true,
        .string = {outcome, sizeof(outcome) - 1},
    };
    assert(capture != NULL);
    saved_stdout = dup(STDOUT_FILENO);
    assert(saved_stdout >= 0);
    assert(dup2(fileno(capture), STDOUT_FILENO) >= 0);
    emit_rule_match(&match, &runtime);
    assert(fflush(stdout) == 0);
    assert(dup2(saved_stdout, STDOUT_FILENO) >= 0);
    close(saved_stdout);
    rewind(capture);
    assert(fread(output, 1, sizeof(output) - 1, capture) > 0);
    fclose(capture);
    assert(strstr(output, "ALERT RULE=[sample_rule]") != NULL);
    assert(strstr(output, "RULE_ID=[GGR-TEST-0001]") != NULL);
    assert(strstr(output, "ACTION_ALERT=[1] ACTION_BLOCK=[0]") != NULL);
    assert(strstr(output, "SEVERITY=[high]") != NULL);
    assert(strstr(output, "CONFIDENCE=[medium]") != NULL);
    assert(strstr(output, "AUTHOR=[Example]") != NULL);
    assert(strstr(output, "OPERATION=[exec]") != NULL);
    assert(strstr(output, "OUTCOME=[success]") != NULL);
    assert(strstr(output, "PACK_REVISION=[7]") != NULL);
    assert(strstr(output, "PACK_HASH=[ab00") != NULL);
    assert(strstr(output, "EVIDENCE_COUNT=[1]") != NULL);
    puts("PASS: generic rule alert formatting");
    return 0;
}
