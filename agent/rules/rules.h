#ifndef GATEGUARDIAN_RULES_H
#define GATEGUARDIAN_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define GG_MAX_DIAGNOSTICS 32u
#define GG_DIAGNOSTIC_MESSAGE_SIZE 192u
enum gg_diagnostic_level { GG_DIAGNOSTIC_ERROR, GG_DIAGNOSTIC_WARNING };
enum gg_rule_capability {
    GG_CAP_FILE = 1ULL << 0, GG_CAP_PROCESS = 1ULL << 1,
    GG_CAP_NETWORK = 1ULL << 2, GG_CAP_PARENT = 1ULL << 3,
    GG_CAP_TARGET = 1ULL << 4, GG_CAP_COMMAND_LINE = 1ULL << 5,
    GG_CAP_MEMORY = 1ULL << 6, GG_CAP_FILE_IDENTITY = 1ULL << 7,
    GG_CAP_PROCESS_IDENTITY = 1ULL << 8,
};
struct gg_source_location {
    size_t offset;
    uint32_t line;
    uint32_t column;
};

struct gg_diagnostic {
    enum gg_diagnostic_level level;
    struct gg_source_location location;
    char message[GG_DIAGNOSTIC_MESSAGE_SIZE];
};

struct gg_diagnostics {
    size_t count;
    struct gg_diagnostic items[GG_MAX_DIAGNOSTICS];
};
struct gg_syntax_pack;
struct gg_rule_image;
int gg_rules_parse(const char *name, const uint8_t *data, size_t size,
                   struct gg_syntax_pack **out, struct gg_diagnostics *diagnostics);
void gg_syntax_pack_free(struct gg_syntax_pack *pack);
int gg_rules_compile(const struct gg_syntax_pack *syntax,
                     struct gg_rule_image **out,
                     struct gg_diagnostics *diagnostics);
void gg_rule_image_free(struct gg_rule_image *image);
size_t gg_rule_image_rule_count(const struct gg_rule_image *image);
uint64_t gg_rule_image_capabilities(const struct gg_rule_image *image);
bool gg_diagnostics_have_errors(const struct gg_diagnostics *diagnostics);
size_t gg_diagnostics_warning_count(const struct gg_diagnostics *diagnostics);
#endif
