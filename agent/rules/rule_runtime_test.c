#include "rule_runtime.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void count_match(const struct gg_rule_match *match, void *opaque)
{
    size_t *count = opaque;
    assert(match->identifier_size == strlen("exec_rule"));
    assert(match->author_size == strlen("GateGuardian"));
    assert(memcmp(match->author, "GateGuardian", match->author_size) == 0);
    (*count)++;
}

int main(void)
{
    static const uint8_t source[] =
        "version 1; rule exec_rule {"
        " Metadata { id \"GGR-TEST-0001\"; author \"GateGuardian\";"
        " severity low; confidence high; mitre []; }"
        " Match process { operation = \"exec\"; } Action { alert; } }";
    struct gg_rule_runtime runtime;
    struct process_event event = {
        .timestamp = 1, .type = PROCESS_EXEC,
        .tgid = 10, .process_start_ns = 20,
    };
    struct gg_diagnostics diagnostics = {0};
    size_t matches = 0;

    strcpy(event.comm, "tool");
    assert(gg_rule_runtime_init(&runtime, source, sizeof(source) - 1,
                                &diagnostics) == 0);
    assert(gg_rule_runtime_observe_process(&runtime, &event, NULL,
                                           count_match, &matches) == 1);
    assert(matches == 1);
    assert(runtime.image != NULL);
    assert(runtime.source_hash[0] != 0 || runtime.source_hash[1] != 0);
    gg_rule_runtime_destroy(&runtime);
    puts("PASS: rule runtime compiles, seals, evaluates, and shuts down");
    return 0;
}
