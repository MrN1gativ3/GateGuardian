#ifndef GATEGUARDIAN_RULE_RUNTIME_H
#define GATEGUARDIAN_RULE_RUNTIME_H

#include "rule_event.h"

struct gg_rule_runtime {
    int image_fd;
    size_t image_size;
    const struct gg_rule_image *image;
    uint8_t source_hash[GG_CONTENT_HASH_SIZE];
    uint64_t revision;
    struct gg_engine engine;
};

int gg_rule_runtime_init(struct gg_rule_runtime *runtime,
                         const uint8_t *source, size_t source_size,
                         struct gg_diagnostics *diagnostics);
int gg_rule_runtime_init_verified(
    struct gg_rule_runtime *runtime, int pack_fd,
    const uint8_t public_key[GG_PUBLIC_KEY_SIZE], uint64_t minimum_revision,
    struct gg_diagnostics *diagnostics);
void gg_rule_runtime_destroy(struct gg_rule_runtime *runtime);
int gg_rule_runtime_observe_file(struct gg_rule_runtime *runtime,
                                 const struct file_event *event,
                                 const struct gg_process_context *process,
                                 gg_match_fn callback, void *context);
int gg_rule_runtime_observe_process(struct gg_rule_runtime *runtime,
                                    const struct process_event *event,
                                    const struct gg_process_context *process,
                                    gg_match_fn callback, void *context);
int gg_rule_runtime_observe_memory(struct gg_rule_runtime *runtime,
                                   const struct process_memory_event *event,
                                   const struct gg_process_context *process,
                                   gg_match_fn callback, void *context);
int gg_rule_runtime_observe_network(struct gg_rule_runtime *runtime,
                                    const struct network_event *event,
                                    const struct gg_process_context *process,
                                    gg_match_fn callback, void *context);

#endif
