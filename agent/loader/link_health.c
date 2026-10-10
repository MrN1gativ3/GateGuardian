#include "link_health.h"

bool gg_link_identity_matches(const struct gg_link_identity *expected,
                              const struct gg_link_identity *current)
{
    return expected && current && expected->link_id && expected->program_id &&
           current->link_id == expected->link_id &&
           current->program_id == expected->program_id;
}
