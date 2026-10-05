#ifndef GATEGUARDIAN_RULES_H
#define GATEGUARDIAN_RULES_H
#include <stddef.h>
#include <stdint.h>
#define GG_MAX_DIAGNOSTICS 32u
#define GG_DIAGNOSTIC_MESSAGE_SIZE 192u
struct gg_source_location { size_t offset; uint32_t line; uint32_t column; };
struct gg_diagnostic { struct gg_source_location location; char message[GG_DIAGNOSTIC_MESSAGE_SIZE]; };
struct gg_diagnostics { size_t count; struct gg_diagnostic items[GG_MAX_DIAGNOSTICS]; };
struct gg_syntax_pack;
int gg_rules_parse(const char *name, const uint8_t *data, size_t size,
                   struct gg_syntax_pack **out, struct gg_diagnostics *diagnostics);
void gg_syntax_pack_free(struct gg_syntax_pack *pack);
#endif
