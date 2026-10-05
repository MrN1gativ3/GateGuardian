#include "rules.h"
#include "rules_internal.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char *const prefix =
    "version 1; rule test { author \"GateGuardian\";"
    " created \"2026-10-05\"; modified \"2026-10-05\";"
    " severity high; confidence high; ";

static void source_for(char *buffer, size_t capacity, const char *body)
{
    int written = snprintf(buffer, capacity, "%s%s }", prefix, body);
    assert(written > 0 && (size_t)written < capacity);
}

static struct gg_rule_image *compile_ok(const char *body,
                                        struct gg_diagnostics *diagnostics)
{
    char source[16384];
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    source_for(source, sizeof(source), body);
    assert(gg_rules_parse("test.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, diagnostics) == 0);
    assert(image != NULL);
    gg_syntax_pack_free(syntax);
    return image;
}

static void assert_image_offsets(const struct gg_rule_image *image)
{
    const struct gg_compiled_rule *rules;
    const struct gg_compiled_step *steps;

    assert(image->total_size >= sizeof(*image));
    assert(image->rules_offset < image->total_size);
    assert(image->steps_offset < image->total_size);
    assert(image->nodes_offset < image->total_size);
    assert(image->strings_offset <= image->total_size);
    assert(image->strings_size <= image->total_size - image->strings_offset);
    rules = (const void *)((const uint8_t *)image + image->rules_offset);
    steps = (const void *)((const uint8_t *)image + image->steps_offset);
    assert(rules[0].identifier_offset >= image->strings_offset);
    assert(rules[0].identifier_offset + rules[0].identifier_size <=
           image->total_size);
    assert(steps[rules[0].first_step].root_node < image->node_count);
}

static void compile_bad(const char *body)
{
    char source[16384];
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = (void *)1;
    source_for(source, sizeof(source), body);
    assert(gg_rules_parse("bad.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) != 0);
    assert(image == NULL);
    assert(gg_diagnostics_have_errors(&diagnostics));
    gg_syntax_pack_free(syntax);
}

static void test_supported_fields_and_capabilities(void)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_rule_image *image = compile_ok(
        "sequence within 30s {"
        " changed: file where operation in [\"create\", \"write\", \"rename\"]"
        "  and file.directory == \"/tmp\" and file.name matches \"*.bin\""
        "  and file.full_path under \"/tmp\" and file.mode >= 0;"
        " executed: process where operation == \"exec\""
        "  and executable == $changed.file"
        "  and process.executable.name == \"payload.bin\""
        "  and process.command_line contains \"--run\""
        "  and not process.arguments_truncated"
        "  and parent.name != \"systemd\" and memory.execute;"
        " connected: network where operation == \"connect\""
        "  and actor == $executed.actor"
        "  and event.outcome in [\"success\", \"pending\"]"
        "  and network.family == \"ipv4\""
        "  and network.address in cidr\"10.0.0.0/8\""
        "  and network.port in [443, 8443] and not network.loopback; }",
        &diagnostics);
    assert(gg_rule_image_rule_count(image) == 1);
    assert((gg_rule_image_capabilities(image) & GG_CAP_FILE) != 0);
    assert((gg_rule_image_capabilities(image) & GG_CAP_PROCESS) != 0);
    assert((gg_rule_image_capabilities(image) & GG_CAP_NETWORK) != 0);
    assert((gg_rule_image_capabilities(image) & GG_CAP_PARENT) != 0);
    assert((gg_rule_image_capabilities(image) & GG_CAP_COMMAND_LINE) != 0);
    assert((gg_rule_image_capabilities(image) & GG_CAP_MEMORY) != 0);
    assert(!gg_diagnostics_have_errors(&diagnostics));
    assert_image_offsets(image);
    gg_rule_image_free(image);

    memset(&diagnostics, 0, sizeof(diagnostics));
    image = compile_ok(
        "match network where operation == \"connect\""
        " and event.outcome == \"success\""
        " and network.address in [cidr\"10.0.0.0/8\", cidr\"192.168.0.0/16\"];",
        &diagnostics);
    gg_rule_image_free(image);
}

static void test_source_types_and_unstable_fields(void)
{
    compile_bad("match network where file.name == \"x\";");
    compile_bad("match file where network.port == 443;");
    compile_bad("match process where process.pid == 1;");
    compile_bad("match file where file.inode == 1;");
    compile_bad("match network where network.socket_fd == 3;");
    compile_bad("match process where memory.address == 4096;");
    compile_bad("match process where process.name == 7;");
    compile_bad("match process where process.name under \"/bin\";");
    compile_bad("match process where process.name matches \"/**/bash\";");
    compile_bad("match network where network.address == \"127.0.0.1\";");
    compile_bad("match network where network.port in cidr\"10.0.0.0/8\";");
    compile_bad("match process where not process.name;");
    compile_bad("match process where [\"a\"] == [\"a\"];");
}

static void test_sequence_relationships(void)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_rule_image *image = compile_ok(
        "sequence within 5s {"
        " first: process where operation == \"exec\";"
        " second: process where actor == $first.actor and target == $first.parent; }",
        &diagnostics);
    gg_rule_image_free(image);
    compile_bad("sequence within 5s { first: process where actor == $later.actor; later: process where actor == $first.actor; }");
    compile_bad("sequence within 5s { first: file where operation == \"write\"; second: process where actor == $first.file; }");
    compile_bad("sequence within 5s { first: process where operation == \"exec\"; second: network where network.port == 443; }");
    compile_bad("sequence within 5s { first: process where operation == \"exec\"; second: network where actor == $first.actor or network.port == 443; }");
    compile_bad("sequence within 5s { first: network where operation == \"connect\"; second: network where actor == $first.actor and network.port == $first.network.port; }");
}

static void test_metadata_and_wildcards(void)
{
    static const char source[] =
        "version 1; rule dates { author \"A\"; created \"2026-10-06\";"
        " modified \"2026-10-05\"; severity low; confidence low;"
        " match process where operation == \"exec\"; }";
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = (void *)1;
    struct gg_diagnostics diagnostics = {0};
    assert(gg_rules_parse("dates.ggr", (const uint8_t *)source,
                          strlen(source), &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) != 0);
    assert(image == NULL);
    gg_syntax_pack_free(syntax);
    compile_bad("match file where file.name matches \"*****************x\";");
    compile_bad("match process where process.command_line matches \"a**b\";");
}

static void test_metadata_requires_utf8(void)
{
    static const uint8_t source[] =
        "version 1; rule utf8 { author \"\xff\"; created \"2026-10-05\";"
        " modified \"2026-10-05\"; severity low; confidence low;"
        " match process where operation == \"exec\"; }";
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = (void *)1;
    struct gg_diagnostics diagnostics = {0};

    assert(gg_rules_parse("utf8.ggr", source, sizeof(source) - 1,
                          &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) != 0);
    assert(image == NULL);
    assert(gg_diagnostics_have_errors(&diagnostics));
    gg_syntax_pack_free(syntax);
}

static void test_quality_warnings(void)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_rule_image *image = compile_ok(
        "match network where operation == \"connect\" and process.name == \"curl\";",
        &diagnostics);
    assert(gg_diagnostics_warning_count(&diagnostics) >= 2);
    assert(!gg_diagnostics_have_errors(&diagnostics));
    gg_rule_image_free(image);
    memset(&diagnostics, 0, sizeof(diagnostics));
    image = compile_ok("match process where operation == \"exec\" and process.command_line contains \"curl\";",
                       &diagnostics);
    assert(gg_diagnostics_warning_count(&diagnostics) >= 2);
    gg_rule_image_free(image);
}

int main(void)
{
    test_supported_fields_and_capabilities();
    test_source_types_and_unstable_fields();
    test_sequence_relationships();
    test_metadata_and_wildcards();
    test_metadata_requires_utf8();
    test_quality_warnings();
    puts("PASS: rule schema, types, sequences, capabilities, and linting");
    return 0;
}
