#include "link_health.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    struct gg_link_identity expected = {.link_id = 7, .program_id = 11};
    struct gg_link_identity current = expected;

    assert(gg_link_identity_matches(&expected, &current));
    current.link_id = 8;
    assert(!gg_link_identity_matches(&expected, &current));
    current = expected;
    current.program_id = 12;
    assert(!gg_link_identity_matches(&expected, &current));
    current = (struct gg_link_identity){0};
    assert(!gg_link_identity_matches(&expected, &current));
    puts("PASS: BPF link identity rejects detach and replacement");
    return 0;
}
