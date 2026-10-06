#ifndef GATEGUARDIAN_RULE_FILES_H
#define GATEGUARDIAN_RULE_FILES_H

#include "../rules/rules.h"

int gg_rule_key_load(const char *path, uint8_t key[GG_PUBLIC_KEY_SIZE]);
int gg_rule_revision_load(const char *path, uint64_t *revision);
int gg_rule_revision_commit(const char *path, uint64_t revision);

#endif
