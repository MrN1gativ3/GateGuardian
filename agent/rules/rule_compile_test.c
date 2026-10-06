#include "rules.h"
#include "rules_internal.h"
#include "../include/ggr_exec_policy.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const char *const metadata =
    "Metadata { id \"GGR-TEST-0001\"; author \"GateGuardian\";"
    " severity high; confidence high; mitre [\"T1059.004\"]; }";

static struct gg_rule_image *compile_source(const char *source,
                                             bool expected)
{
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    struct gg_diagnostics diagnostics = {0};
    int result = gg_rules_parse("test.ggr", (const uint8_t *)source,
                                strlen(source), &syntax, &diagnostics);
    assert(result == 0);
    result = gg_rules_compile(syntax, &image, &diagnostics);
    if (expected && result)
        fprintf(stderr, "compile error at %u:%u: %s\n",
                diagnostics.items[0].location.line,
                diagnostics.items[0].location.column,
                diagnostics.items[0].message);
    assert((result == 0) == expected);
    assert((image != NULL) == expected);
    if (!expected)
        assert(gg_diagnostics_have_errors(&diagnostics));
    gg_syntax_pack_free(syntax);
    return image;
}

static void compile_body_bad(const char *body)
{
    char source[8192];
    int written = snprintf(source, sizeof(source),
        "version 1; rule TEST { %s %s Action { alert; } }", metadata, body);
    assert(written > 0 && (size_t)written < sizeof(source));
    gg_rule_image_free(compile_source(source, false));
}

static void test_compiles_complete_rule(void)
{
    char source[16384];
    const struct gg_compiled_rule *rules;
    const struct gg_compiled_step *steps;
    struct gg_rule_image *image;
    int written = snprintf(source, sizeof(source),
        "version 1; rule COMPLETE { %s"
        " Match file { file.name = \"*.sh\"; file.path = \"/tmp/*\";"
        " file.owner = \"root\"; file.executable = true;"
        " process.name = [\"bash\", \"sh\"];"
        " process.path = \"/usr/bin/*\"; process.command_line = \"*curl*\";"
        " process.user = \"root\"; operation = [\"create\" && \"write\"]; }"
        " Exclude file { process.name = \"dnf\"; }"
        " Next process { process.parent_name = \"systemd\";"
        " process.parent_path = \"/usr/lib/systemd/systemd\";"
        " process.name = \"bash\"; process.path = \"/tmp/*\";"
        " process.command_line = \"*payload*\"; process.user = \"root\";"
        " operation = \"exec\"; }"
        " Next network { network.protocol = \"tcp\";"
        " network.destination_ip = \"10.10.10.*\";"
        " network.destination_port = [443, 8080]; operation = \"connect\"; }"
        " Action { alert; } }", metadata);
    assert(written > 0 && (size_t)written < sizeof(source));
    image = compile_source(source, true);
    assert(image->rule_count == 1 && image->step_count == 3);
    assert(image->strings_size > 0 && image->node_count > 0);
    rules = (const void *)((const uint8_t *)image + image->rules_offset);
    steps = (const void *)((const uint8_t *)image + image->steps_offset);
    assert(rules[0].actions == GG_ACTION_ALERT);
    assert(!gg_rule_image_has_block_actions(image));
    assert(rules[0].metadata_id_size == strlen("GGR-TEST-0001"));
    assert(rules[0].window_ns == GG_INTERNAL_CORRELATION_WINDOW_NS);
    assert(steps[0].operation_all_mask != 0);
    gg_rule_image_free(image);
}

static void test_process_exec_block_profile(void)
{
    char source[8192];
    const struct gg_exec_policy_rule *policies;
    struct gg_rule_image *image;
    size_t policy_count;
    int written = snprintf(source, sizeof(source),
        "version 1; rule BLOCK_EXEC { %s"
        " Match process { process.name = [\"bash\", \"sh\"];"
        " process.path = \"/tmp/*\"; process.user = \"root\";"
        " operation = \"exec\"; } Action { alert; block; } }", metadata);
    assert(written > 0 && (size_t)written < sizeof(source));
    image = compile_source(source, true);
    assert(gg_rule_image_has_block_actions(image));
    policy_count = gg_rule_image_exec_policies(image, &policies);
    assert(policy_count == 1);
    assert(policies[0].name_count == 2);
    assert(policies[0].path_count == 1 && policies[0].paths[0].prefix);
    assert(policies[0].user_count == 1 && policies[0].users[0] == 0);
    assert(gg_exec_policy_rule_matches(&policies[0], "bash", 4,
                                       "/tmp/payload", 12, 0));
    assert(!gg_exec_policy_rule_matches(&policies[0], "zsh", 3,
                                        "/tmp/payload", 12, 0));
    assert(!gg_exec_policy_rule_matches(&policies[0], "bash", 4,
                                        "/usr/bin/bash", 13, 0));
    assert(gg_exec_policy_rule_may_match_without_path(&policies[0], 0));
    assert(!gg_exec_policy_rule_may_match_without_path(&policies[0], 1));
    gg_rule_image_free(image);

    compile_source(
        "version 1; rule B { Metadata { id \"GGR-BLOCK-0001\"; author \"A\"; severity high; confidence high; mitre []; }"
        " Match process { operation = \"exec\"; } Next process { operation = \"exec\"; } Action { block; } }",
        false);
    compile_source(
        "version 1; rule B { Metadata { id \"GGR-BLOCK-0002\"; author \"A\"; severity high; confidence high; mitre []; }"
        " Match process { operation = \"exec\"; } Exclude process { process.name = \"trusted\"; } Action { block; } }",
        false);
    compile_source(
        "version 1; rule B { Metadata { id \"GGR-BLOCK-0003\"; author \"A\"; severity high; confidence high; mitre []; }"
        " Match process { process.command_line = \"*curl*\"; operation = \"exec\"; } Action { block; } }",
        false);
    compile_source(
        "version 1; rule B { Metadata { id \"GGR-BLOCK-0004\"; author \"A\"; severity high; confidence high; mitre []; }"
        " Match process { process.path = \"*/payload\"; operation = \"exec\"; } Action { block; } }",
        false);
    compile_source(
        "version 1; rule B { Metadata { id \"GGR-BLOCK-0005\"; author \"A\"; severity high; confidence high; mitre []; }"
        " Match file { operation = \"write\"; } Action { block; } }",
        false);
    compile_source(
        "version 1; rule B { Metadata { id \"GGR-BLOCK-0006\"; author \"A\"; severity high; confidence high; mitre []; }"
        " Match network { operation = \"connect\"; } Action { block; } }",
        false);
}

static void test_field_and_value_validation(void)
{
    compile_body_bad("Match process { process.pid = 1; operation = \"exec\"; }");
    compile_body_bad("Match file { network.destination_port = 443; operation = \"write\"; }");
    compile_body_bad("Match network { network.destination_port = \"*.com\"; operation = \"connect\"; }");
    compile_body_bad("Match file { file.owner = 443; operation = \"write\"; }");
    compile_body_bad("Match file { file.owner = \"Bad!\"; operation = \"write\"; }");
    compile_body_bad("Match file { file.name = [\"a\" && \"b\"]; operation = \"write\"; }");
    compile_body_bad("Match process { process.name = \"bash\"; process.name = \"sh\"; operation = \"exec\"; }");
    compile_body_bad("Match process { process.name = [\"bash\", 7]; operation = \"exec\"; }");
    compile_body_bad("Match network { network.destination_port = 70000; operation = \"connect\"; }");
    compile_body_bad("Match network { network.destination_ip = \"999.1.1.1\"; operation = \"connect\"; }");
    compile_body_bad("Match network { network.destination_ip = \"999.*.*.*\"; operation = \"connect\"; }");
    compile_body_bad("Match network { network.destination_ip = \"10.10.*\"; operation = \"connect\"; }");
    compile_body_bad("Match process { operation = \"launch\"; }");
}

static void test_metadata_and_pack_validation(void)
{
    static const char duplicate_ids[] =
        "version 1;"
        " rule A { Metadata { id \"GGR-X-0001\"; author \"A\"; severity low; confidence low; mitre []; } Match process { operation = \"exec\"; } Action { alert; } }"
        " rule B { Metadata { id \"GGR-X-0001\"; author \"B\"; severity low; confidence low; mitre []; } Match process { operation = \"fork\"; } Action { alert; } }";
    gg_rule_image_free(compile_source(duplicate_ids, false));

    static const char bad_id[] =
        "version 1; rule A { Metadata { id \"bad\"; author \"A\"; severity low; confidence low; mitre []; } Match process { operation = \"exec\"; } Action { alert; } }";
    gg_rule_image_free(compile_source(bad_id, false));

    static const char bad_segmented_id[] =
        "version 1; rule A { Metadata { id \"GGR-X--0001\"; author \"A\"; severity low; confidence low; mitre []; } Match process { operation = \"exec\"; } Action { alert; } }";
    gg_rule_image_free(compile_source(bad_segmented_id, false));

    static const char bad_mitre[] =
        "version 1; rule A { Metadata { id \"GGR-X-0001\"; author \"A\"; severity low; confidence low; mitre [\"TA0043\"]; } Match process { operation = \"exec\"; } Action { alert; } }";
    gg_rule_image_free(compile_source(bad_mitre, false));
}

int main(void)
{
    test_compiles_complete_rule();
    test_process_exec_block_profile();
    test_field_and_value_validation();
    test_metadata_and_pack_validation();
    puts("PASS: GGR V1 schema, metadata, operations, actions, and validation");
    return 0;
}
