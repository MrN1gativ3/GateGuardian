#include "rules.h"
#include "rules_internal.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static struct gg_syntax_pack *parse_ok(const char *source)
{
    struct gg_syntax_pack *pack = NULL;
    struct gg_diagnostics diagnostics = {0};
    int result = gg_rules_parse("test.ggr", (const uint8_t *)source,
                                strlen(source), &pack, &diagnostics);
    if (result != 0)
        fprintf(stderr, "parse error at %u:%u: %s\n",
                diagnostics.items[0].location.line,
                diagnostics.items[0].location.column,
                diagnostics.items[0].message);
    assert(result == 0);
    assert(pack != NULL);
    assert(diagnostics.count == 0);
    return pack;
}

static void parse_bad(const char *source)
{
    struct gg_syntax_pack *pack = (void *)1;
    struct gg_diagnostics diagnostics = {0};
    assert(gg_rules_parse("bad.ggr", (const uint8_t *)source,
                          strlen(source), &pack, &diagnostics) != 0);
    assert(pack == NULL);
    if (!diagnostics.count)
        fprintf(stderr, "missing diagnostic for: %s\n", source);
    assert(diagnostics.count > 0);
    assert(diagnostics.items[0].location.line > 0);
    assert(diagnostics.items[0].location.column > 0);
}

static void test_complete_rule(void)
{
    static const char source[] =
        "# comment\nversion 1;\nrule TEMP_EXEC_NETWORK {\n"
        " Metadata { id \"GGR-CORR-0001\"; author \"GateGuardian\";"
        " severity critical; confidence high; mitre [\"T1105\", \"T1059\"]; }\n"
        " Match file { file.path = \"/tmp/*\"; operation = [\"create\" && \"write\"]; }\n"
        " Exclude file { process.name = [\"dnf\", \"rpm\"]; }\n"
        " Next process { process.path = \"/tmp/*\"; operation = \"exec\"; }\n"
        " Next network { network.destination_port = [443, 8080]; operation = \"connect\"; }\n"
        " Action { alert; block; }\n}\n";
    struct gg_syntax_pack *pack = parse_ok(source);
    assert(pack->version == 1 && pack->rule_count == 1);
    assert(pack->rules[0].identifier.size == strlen("TEMP_EXEC_NETWORK"));
    assert(pack->rules[0].metadata_id.size == strlen("GGR-CORR-0001"));
    assert(pack->rules[0].mitre_count == 2);
    assert(pack->rules[0].match.source == GG_SOURCE_FILE);
    assert(pack->rules[0].match.predicate_count == 2);
    assert(pack->rules[0].match.predicates[1].require_all);
    assert(pack->rules[0].match.predicates[1].value_count == 2);
    assert(pack->rules[0].exclude_count == 1);
    assert(pack->rules[0].next_count == 2);
    assert(pack->rules[0].actions == (GG_ACTION_ALERT | GG_ACTION_BLOCK));
    gg_syntax_pack_free(pack);
}

static void test_scalar_types_and_lists(void)
{
    static const char source[] =
        "version 1; rule TYPES {"
        " Metadata { severity low; id \"GGR-TEST-0001\"; mitre [];"
        " confidence medium; author \"A\\\"B\"; }"
        " Match file { file.name = [\"a\", \"b\"]; file.executable = true;"
        " operation = \"write\"; } Action { alert; } }";
    struct gg_syntax_pack *pack = parse_ok(source);
    assert(pack->rules[0].match.predicates[0].value_count == 2);
    assert(pack->rules[0].match.predicates[1].values[0].kind == GG_SYNTAX_BOOLEAN);
    assert(pack->rules[0].match.predicates[1].values[0].boolean);
    gg_syntax_pack_free(pack);
}

static void test_structure_errors(void)
{
    parse_bad("");
    parse_bad("version 2;");
    parse_bad("version 1;");
    parse_bad("version 1; rule 9bad {}");
    parse_bad("version 1; rule X { Match process { operation = \"exec\"; } Action { alert; } }");
    parse_bad("version 1; rule X { Metadata { id \"GGR-X-0001\"; author \"A\"; severity high; confidence high; mitre []; } Action { alert; } }");
    parse_bad("version 1; rule X { Metadata { id \"GGR-X-0001\"; author \"A\"; severity high; confidence high; mitre []; } Match process {} Action { alert; } }");
    parse_bad("version 1; rule X { Metadata { id \"GGR-X-0001\"; author \"A\"; severity high; confidence high; mitre []; } Match process { operation == \"exec\"; } Action { alert; } }");
    parse_bad("version 1; rule X { Metadata { id \"GGR-X-0001\"; author \"A\"; severity high; confidence high; mitre []; } Match process { operation = [\"exec\", \"fork\" && \"exit\"]; } Action { alert; } }");
    parse_bad("version 1; rule X { Metadata { id \"GGR-X-0001\"; author \"A\"; severity high; confidence high; mitre []; } Match process { operation = \"exec\"; } Next file {} Action { alert; } }");
    parse_bad("version 1; rule X { Metadata { id \"GGR-X-0001\"; author \"A\"; severity high; confidence high; mitre []; } Match process { operation = \"exec\"; } Action {} }");
}

int main(void)
{
    test_complete_rule();
    test_scalar_types_and_lists();
    test_structure_errors();
    puts("PASS: GGR V1 blocks, values, operation sets, actions, and errors");
    return 0;
}
