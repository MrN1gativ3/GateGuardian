#ifndef GATEGUARDIAN_RULES_H
#define GATEGUARDIAN_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define GG_MAX_DIAGNOSTICS 32u
#define GG_DIAGNOSTIC_MESSAGE_SIZE 192u
#define GG_PUBLIC_KEY_SIZE 32u
#define GG_SECRET_KEY_SIZE 32u
#define GG_SIGNATURE_SIZE 64u
#define GG_CONTENT_HASH_SIZE 32u
#define GG_PACK_IDENTIFIER_SIZE 64u
#define GG_PACK_SIGNER_SIZE 64u
#define GG_PACK_SOURCE_NAME_SIZE 255u
#define GG_PACK_MAX_SOURCE_SIZE (4u * 1024u * 1024u)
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
struct gg_exec_policy_rule;
struct gg_pack_manifest {
    uint32_t language_version;
    const char *identifier;
    uint64_t revision;
    const char *created;
    const char *modified;
    const char *signer;
};
struct gg_verified_source {
    uint32_t language_version;
    uint64_t revision;
    char *identifier;
    char *signer;
    char *created;
    char *modified;
    char *source_name;
    uint8_t *source;
    size_t source_size;
    uint8_t content_hash[GG_CONTENT_HASH_SIZE];
    void *storage;
};
int gg_rules_parse(const char *name, const uint8_t *data, size_t size,
                   struct gg_syntax_pack **out, struct gg_diagnostics *diagnostics);
void gg_syntax_pack_free(struct gg_syntax_pack *pack);
int gg_rules_compile(const struct gg_syntax_pack *syntax,
                     struct gg_rule_image **out,
                     struct gg_diagnostics *diagnostics);
void gg_rule_image_free(struct gg_rule_image *image);
size_t gg_rule_image_rule_count(const struct gg_rule_image *image);
uint64_t gg_rule_image_capabilities(const struct gg_rule_image *image);
bool gg_rule_image_has_block_actions(const struct gg_rule_image *image);
size_t gg_rule_image_exec_policies(const struct gg_rule_image *image,
                                   const struct gg_exec_policy_rule **policies);
bool gg_diagnostics_have_errors(const struct gg_diagnostics *diagnostics);
size_t gg_diagnostics_warning_count(const struct gg_diagnostics *diagnostics);
int gg_pack_write(const char *source_name, const uint8_t *source,
                  size_t source_size, const struct gg_pack_manifest *manifest,
                  const uint8_t secret_key[GG_SECRET_KEY_SIZE], int output_fd,
                  struct gg_diagnostics *diagnostics);
int gg_pack_verify_fd(int fd,
                      const uint8_t public_key[GG_PUBLIC_KEY_SIZE],
                      uint64_t minimum_revision,
                      struct gg_verified_source *out,
                      struct gg_diagnostics *diagnostics);
void gg_verified_source_free(struct gg_verified_source *source);
int gg_rule_image_seal(const struct gg_rule_image *image, int *sealed_fd,
                       size_t *sealed_size,
                       struct gg_diagnostics *diagnostics);
const struct gg_rule_image *gg_rule_image_map(int sealed_fd,
                                              size_t sealed_size);
void gg_rule_image_unmap(const struct gg_rule_image *image,
                         size_t sealed_size);
#endif
