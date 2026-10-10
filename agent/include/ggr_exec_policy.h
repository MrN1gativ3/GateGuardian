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

#ifdef __BPF__
#define GG_POLICY_FUNCTION static __attribute__((noinline))
#else
#define GG_POLICY_FUNCTION static inline __attribute__((always_inline))
#endif
#define GG_POLICY_INLINE static inline __attribute__((always_inline))

/* Separate BPF subprograms keep matcher state from multiplying across rules. */
GG_POLICY_FUNCTION int gg_exec_policy_rule_valid(
    const struct gg_exec_policy_rule *rule)
{
    return rule->name_count <= GG_EXEC_POLICY_MAX_VALUES &&
           rule->path_count <= GG_EXEC_POLICY_MAX_VALUES &&
           rule->user_count <= GG_EXEC_POLICY_MAX_VALUES;
}

#ifdef __BPF__
struct gg_exec_policy_compare {
    const char *pattern;
    const char *text;
    unsigned int size;
    int matched;
};

static long gg_exec_policy_compare_byte(unsigned int index, void *opaque)
{
    struct gg_exec_policy_compare *compare = opaque;
    if (index >= compare->size || index >= GG_EXEC_POLICY_PATTERN_SIZE)
        return 1;
    if (compare->pattern[index] != compare->text[index]) {
        compare->matched = 0;
        return 1;
    }
    return 0;
}
#endif

GG_POLICY_FUNCTION int gg_exec_policy_pattern_matches(
    const struct gg_exec_policy_pattern *pattern,
    const char *text, unsigned int text_size)
{
    if (pattern->size > GG_EXEC_POLICY_PATTERN_SIZE ||
        pattern->size > text_size || (!pattern->prefix && pattern->size != text_size))
        return 0;
#ifdef __BPF__
    struct gg_exec_policy_compare compare = {
        .pattern = pattern->value,
        .text = text,
        .size = pattern->size,
        .matched = 1,
    };
    if (bpf_loop(compare.size, gg_exec_policy_compare_byte, &compare, 0) < 0)
        return 0;
    return compare.matched;
#else
    unsigned int index;
    for (index = 0; index < GG_EXEC_POLICY_PATTERN_SIZE; index++) {
        if (index >= pattern->size)
            break;
        if (pattern->value[index] != text[index])
            return 0;
    }
    return 1;
#endif
}

#ifdef __BPF__
struct gg_exec_policy_pattern_list {
    const struct gg_exec_policy_pattern *patterns;
    const char *text;
    unsigned int text_size;
    int matched;
};

static long gg_exec_policy_match_pattern(unsigned int index, void *opaque)
{
    struct gg_exec_policy_pattern_list *list = opaque;
    if (index >= GG_EXEC_POLICY_MAX_VALUES)
        return 1;
    if (gg_exec_policy_pattern_matches(&list->patterns[index], list->text,
                                       list->text_size)) {
        list->matched = 1;
        return 1;
    }
    return 0;
}
#endif

GG_POLICY_FUNCTION int gg_exec_policy_patterns_match(
    const struct gg_exec_policy_pattern *patterns, unsigned int count,
    const char *text, unsigned int text_size)
{
    if (!count)
        return 1;
#ifdef __BPF__
    struct gg_exec_policy_pattern_list list = {
        .patterns = patterns,
        .text = text,
        .text_size = text_size,
    };
    if (bpf_loop(count, gg_exec_policy_match_pattern, &list, 0) < 0)
        return 0;
    return list.matched;
#else
    for (unsigned int index = 0; index < GG_EXEC_POLICY_MAX_VALUES; index++) {
        if (index >= count)
            break;
        if (gg_exec_policy_pattern_matches(&patterns[index], text, text_size))
            return 1;
    }
    return 0;
#endif
}

GG_POLICY_INLINE int gg_exec_policy_rule_matches(
    const struct gg_exec_policy_rule *rule,
    const char *name, unsigned int name_size,
    const char *path, unsigned int path_size,
    unsigned int uid)
{
    unsigned int index;
    if (!gg_exec_policy_rule_valid(rule))
        return 0;
    if (!gg_exec_policy_patterns_match(rule->names, rule->name_count,
                                       name, name_size))
        return 0;
    if (!gg_exec_policy_patterns_match(rule->paths, rule->path_count,
                                       path, path_size))
        return 0;
    int matched = rule->user_count == 0;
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
GG_POLICY_FUNCTION int gg_exec_policy_rule_may_match_without_path(
    const struct gg_exec_policy_rule *rule, unsigned int uid)
{
    unsigned int index;
    if (!gg_exec_policy_rule_valid(rule))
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

#undef GG_POLICY_FUNCTION
#undef GG_POLICY_INLINE

#endif
