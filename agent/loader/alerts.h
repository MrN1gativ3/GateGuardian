#ifndef GATEGUARDIAN_ALERTS_H
#define GATEGUARDIAN_ALERTS_H

#include "../rules/rule_event.h"

void emit_rule_match(const struct gg_rule_match *match, void *context);

#endif
