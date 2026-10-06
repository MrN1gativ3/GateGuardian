#ifndef GATEGUARDIAN_FILE_EVENTS_H
#define GATEGUARDIAN_FILE_EVENTS_H

#include <stddef.h>

struct gg_rule_runtime;
struct enrichment_cache;

struct file_event_context {
    struct gg_rule_runtime *rules;
    struct enrichment_cache *enrichment;
    int alerts_only;
};

int file_event_handler(void *ctx, void *data, size_t len);

#endif
