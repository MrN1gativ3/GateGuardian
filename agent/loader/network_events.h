#ifndef GATEGUARDIAN_NETWORK_EVENTS_H
#define GATEGUARDIAN_NETWORK_EVENTS_H

#include <stddef.h>

struct gg_rule_runtime;
struct enrichment_cache;

struct network_event_context {
    struct gg_rule_runtime *rules;
    struct enrichment_cache *enrichment;
    int alerts_only;
};

int network_event_handler(void *ctx, void *data, size_t len);

#endif
