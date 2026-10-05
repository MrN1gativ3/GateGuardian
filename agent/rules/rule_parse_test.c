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
    assert(diagnostics.count > 0);
    assert(diagnostics.items[0].location.line > 0);
    assert(diagnostics.items[0].location.column > 0);
}

static void test_match_and_precedence(void)
{
    static const char source[] =
        "# comment\nversion 1;\nrule exact_exec {\n"
        " title \"Exact \\\"execution\\\"\"; author \"GateGuardian\";\n"
        " description \"line\\ntext\"; created \"2026-10-05\";\n"
        " modified \"2026-10-05\"; severity high; confidence medium;\n"
        " tags [\"process\", \"test\"];\n"
        " match process where not process.arguments_truncated and\n"
        "   (operation == \"exec\" or process.name in [\"sh\", \"bash\"]);\n}\n";
    struct gg_syntax_pack *pack = parse_ok(source);
    assert(pack->version == 1 && pack->rule_count == 1);
    assert(pack->rules[0].identifier.size == strlen("exact_exec"));
    assert(pack->rules[0].tag_count == 2 && !pack->rules[0].is_sequence);
    assert(pack->rules[0].body.match.source == GG_SOURCE_PROCESS);
    assert(pack->rules[0].body.match.condition->operator == GG_OPERATOR_AND);
    gg_syntax_pack_free(pack);
}

static void test_literals_and_sequence(void)
{
    static const char source[] =
        "version 1; rule correlated { author \"GateGuardian\";"
        " created \"2026-10-05\"; modified \"2026-10-05\";"
        " severity critical; confidence high; sequence within 500ms {"
        " changed: file where operation in [\"write\", \"rename\"] and flags >= 0x10 and result >= -1;"
        " executed: process where executable == $changed.file and memory.execute == true;"
        " connected: network where actor == $executed.actor and network.address == ip\"127.0.0.1\""
        " and network.address in [cidr\"10.0.0.0/8\", cidr\"192.168.0.0/16\"]; } }";
    struct gg_syntax_pack *pack = parse_ok(source);
    assert(pack->rules[0].is_sequence);
    assert(pack->rules[0].body.sequence.window_ns == 500000000ULL);
    assert(pack->rules[0].body.sequence.step_count == 3);
    assert(pack->rules[0].body.sequence.steps[2].match.source == GG_SOURCE_NETWORK);
    gg_syntax_pack_free(pack);
}

static void test_operators_and_errors(void)
{
    struct gg_syntax_pack *pack = parse_ok(
        "version 1; rule operators { author \"A\"; created \"2026-10-05\";"
        " modified \"2026-10-05\"; severity low; confidence low;"
        " match file where exists(file.full_path) and file.full_path under \"/tmp\""
        " and file.name matches \"*.sh\" and process.command_line contains \"curl\""
        " and process.command_line starts_with \"/bin/\""
        " and process.command_line ends_with \"x\"; }");
    gg_syntax_pack_free(pack);

    pack = parse_ok("version 1; rule hour { author \"A\"; created \"2026-10-05\";"
                    " modified \"2026-10-05\"; severity info; confidence low;"
                    " sequence within 1h { a: process where operation != \"exit\";"
                    " b: process where actor == $a.actor; } }");
    assert(pack->rules[0].body.sequence.window_ns == 3600000000000ULL);
    gg_syntax_pack_free(pack);

    parse_bad("");
    parse_bad("version 2;");
    parse_bad("version 1;");
    parse_bad("version 1; rule 9bad {}");
    parse_bad("version 1; rule x { match process where true; }");
    parse_bad("version 1; rule x { author \"bad\\q\"; match process where true; }");
    parse_bad("version 1; rule x { author \"bad\\xzz\"; match process where true; }");
    parse_bad("version 1; rule x { author \"unterminated; }");
    parse_bad("version 1; rule x { author \"A\"; created \"2026-10-05\";"
              " modified \"2026-10-05\"; severity high; confidence high;"
              " sequence within 5s { only: process where true; } }");
}

int main(void)
{
    test_match_and_precedence();
    test_literals_and_sequence();
    test_operators_and_errors();
    puts("PASS: rule parser syntax, precedence, literals, sequences, and errors");
    return 0;
}
