#include "../include/events.h"
#include "output.h"
#include "file_events.h"
#include "normalize.h"
#include "enrichment.h"
#include "alerts.h"
#include "../rules/rule_runtime.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int file_event_handler(void *ctx, void *data, size_t len)
{
    struct file_event_context *context = ctx;
    struct file_event compact;
    const struct file_event *event = data;
    if (len < GG_FILE_EVENT_BASE_SIZE || len != gg_file_event_size(event->type)) {
        fprintf(stderr, "Invalid file record size: %zu\n", len);
        return -EINVAL;
    }
    /* Expand only the omitted tail. Existing normalization sees the same fields. */
    if (len == GG_FILE_EVENT_BASE_SIZE) {
        memcpy(&compact, data, len);
        memset(compact.new_path, 0, sizeof(compact) - len);
        event = &compact;
    }
    struct normalized_event normalized;
    if (normalize_file_event(event, &normalized)) {
        fprintf(stderr, "Invalid file event type: %u\n", event->type);
        return -EINVAL;
    }
    if (context && context->alerts_only) {
        const struct process_identity *identity = enrichment_lookup(
            context->enrichment, &normalized);
        struct gg_process_context process = {0};
        enrichment_rule_context(context->enrichment, identity, &process);
        return context->rules ? gg_rule_runtime_observe_file(
            context->rules, event, &process, emit_rule_match, context->rules) : 0;
    }
    static const char *names[] = {
        "UNKNOWN", "OPEN", "READ_CHECK", "WRITE_CHECK", "DELETE", "RENAME",
        "LINK", "SYMLINK", "CHMOD", "CHOWN", "CREATE", "MKDIR", "RMDIR", "TRUNCATE"
    };
    const char *name = event->type < sizeof(names) / sizeof(names[0]) ? names[event->type] : "UNKNOWN";
    printf("%s ATTEMPT MONOTONIC_NS=[%" PRIu64 "] "
           "PID=[%u] TGID=[%u] UID=[%u] GID=[%u] "
           "PRIOR_LSM_RET=[%d] CAPTURE_ERRORS=[%u] "
           "INODE=[%" PRIu64 "] DEV=[%" PRIu64 "] "
           "FLAGS=[0x%x] MODE=[%o] RENAME_FLAGS=[0x%x] RDEV=[%u]",
           name, event->timestamp, event->pid, event->tgid, event->uid, event->gid,
           event->lsm_ret, event->capture_errors, event->inode, event->dev,
           event->flags, event->mode, event->rename_flags, event->rdev);

    print_text_field("COMM", event->comm, sizeof(event->comm));
    print_text_field("PATH", event->path, sizeof(event->path));
    print_text_field("NAME", event->file_name, sizeof(event->file_name));
    print_text_field("NEW_PATH", event->new_path, sizeof(event->new_path));
    print_text_field("NEW_NAME", event->new_file_name, sizeof(event->new_file_name));

    if (event->type == FILE_CHOWN) {
        /* UINT32_MAX is the kernel's "leave this ownership unchanged" value. */
        if (event->new_uid == UINT32_MAX)
            printf(" NEW_UID=[unchanged]");
        else
            printf(" NEW_UID=[%u]", event->new_uid);
        if (event->new_gid == UINT32_MAX)
            printf(" NEW_GID=[unchanged]");
        else
            printf(" NEW_GID=[%u]", event->new_gid);
    }
    printf(" PROCESS_START_NS=[%" PRIu64 "] SOURCE=[%s] OUTCOME=[%s]",
           normalized.process_start_ns, event_source_name(normalized.source),
           event_outcome_name(normalized.outcome));
    const struct process_identity *identity = print_enrichment(
        context ? context->enrichment : NULL, &normalized);
    struct gg_process_context process = {0};
    enrichment_rule_context(context ? context->enrichment : NULL,
                            identity, &process);
    putchar('\n');
    if (context && context->rules) {
        int result = gg_rule_runtime_observe_file(context->rules, event,
                                                  &process,
                                                  emit_rule_match,
                                                  context->rules);
        if (result < 0)
            return result;
    }
    return ferror(stdout) ? -EIO : 0;
}
