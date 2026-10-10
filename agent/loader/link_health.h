#ifndef GATEGUARDIAN_LINK_HEALTH_H
#define GATEGUARDIAN_LINK_HEALTH_H

#include <stdbool.h>
#include <stdint.h>

struct gg_link_identity {
    uint32_t link_id;
    uint32_t program_id;
};

bool gg_link_identity_matches(const struct gg_link_identity *expected,
                              const struct gg_link_identity *current);

#endif
