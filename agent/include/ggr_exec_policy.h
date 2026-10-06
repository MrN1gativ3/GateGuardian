#ifndef GATEGUARDIAN_GGR_EXEC_POLICY_H
#define GATEGUARDIAN_GGR_EXEC_POLICY_H

#define GG_EXEC_POLICY_MAX_RULES 32u
#define GG_EXEC_POLICY_MAX_VALUES 8u
#define GG_EXEC_POLICY_PATTERN_SIZE 256u

struct gg_exec_policy_pattern {
    unsigned short size;
    unsigned char prefix;
    unsigned char reserved;
    char value[GG_EXEC_POLICY_PATTERN_SIZE];
};

/* Values within one field are OR; populated fields within one rule are AND. */
struct gg_exec_policy_rule {
    unsigned char name_count;
    unsigned char path_count;
    unsigned char user_count;
    unsigned char reserved;
    struct gg_exec_policy_pattern names[GG_EXEC_POLICY_MAX_VALUES];
    struct gg_exec_policy_pattern paths[GG_EXEC_POLICY_MAX_VALUES];
    unsigned int users[GG_EXEC_POLICY_MAX_VALUES];
};

#define GG_POLICY_INLINE static inline __attribute__((always_inline))

GG_POLICY_INLINE int gg_exec_policy_pattern_matches(
    const struct gg_exec_policy_pattern *pattern,
    const char *text, unsigned int text_size)
{
    unsigned int index;
    if (pattern->size > GG_EXEC_POLICY_PATTERN_SIZE ||
        pattern->size > text_size || (!pattern->prefix && pattern->size != text_size))
        return 0;
    for (index = 0; index < GG_EXEC_POLICY_PATTERN_SIZE; index++) {
        if (index >= pattern->size)
            break;
        if (pattern->value[index] != text[index])
            return 0;
    }
    return 1;
}

GG_POLICY_INLINE int gg_exec_policy_rule_matches(
    const struct gg_exec_policy_rule *rule,
    const char *name, unsigned int name_size,
    const char *path, unsigned int path_size,
    unsigned int uid)
{
    unsigned int index;
    int matched = rule->name_count == 0;
    if (rule->name_count > GG_EXEC_POLICY_MAX_VALUES ||
        rule->path_count > GG_EXEC_POLICY_MAX_VALUES ||
        rule->user_count > GG_EXEC_POLICY_MAX_VALUES)
        return 0;
    for (index = 0; index < GG_EXEC_POLICY_MAX_VALUES; index++) {
        if (index >= rule->name_count)
            break;
        if (gg_exec_policy_pattern_matches(&rule->names[index], name, name_size))
            matched = 1;
    }
    if (!matched)
        return 0;
    matched = rule->path_count == 0;
    for (index = 0; index < GG_EXEC_POLICY_MAX_VALUES; index++) {
        if (index >= rule->path_count)
            break;
        if (gg_exec_policy_pattern_matches(&rule->paths[index], path, path_size))
            matched = 1;
    }
    if (!matched)
        return 0;
    matched = rule->user_count == 0;
    for (index = 0; index < GG_EXEC_POLICY_MAX_VALUES; index++) {
        if (index >= rule->user_count)
            break;
        if (rule->users[index] == uid)
            matched = 1;
    }
    return matched;
}

/* Used only when the kernel cannot resolve the executable path. A matching
 * user means the rule could deny this execution, so enforcement fails closed
 * rather than letting a crafted path bypass it. */
GG_POLICY_INLINE int gg_exec_policy_rule_may_match_without_path(
    const struct gg_exec_policy_rule *rule, unsigned int uid)
{
    unsigned int index;
    if (rule->name_count > GG_EXEC_POLICY_MAX_VALUES ||
        rule->path_count > GG_EXEC_POLICY_MAX_VALUES ||
        rule->user_count > GG_EXEC_POLICY_MAX_VALUES)
        return 0;
    if (!rule->user_count)
        return 1;
    for (index = 0; index < GG_EXEC_POLICY_MAX_VALUES; index++) {
        if (index >= rule->user_count)
            break;
        if (rule->users[index] == uid)
            return 1;
    }
    return 0;
}

#undef GG_POLICY_INLINE

#endif
