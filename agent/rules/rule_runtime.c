#include "rule_runtime.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <openssl/evp.h>

static int init_source(struct gg_rule_runtime *runtime, const char *source_name,
                       const uint8_t *source, size_t source_size,
                       struct gg_diagnostics *diagnostics)
{
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *compiled = NULL;
    size_t hash_size = 0;
    int result;

    if (!runtime || !source || !source_size || !diagnostics)
        return -EINVAL;
    memset(runtime, 0, sizeof(*runtime));
    runtime->image_fd = -1;
    if (EVP_Q_digest(NULL, "SHA256", NULL, source, source_size,
                     runtime->source_hash, &hash_size) != 1 ||
        hash_size != sizeof(runtime->source_hash)) {
        result = -EIO;
        goto fail;
    }
    result = gg_rules_parse(source_name, source, source_size,
                            &syntax, diagnostics);
    if (!result)
        result = gg_rules_compile(syntax, &compiled, diagnostics);
    if (!result)
        result = gg_rule_image_seal(compiled, &runtime->image_fd,
                                    &runtime->image_size, diagnostics);
    gg_rule_image_free(compiled);
    gg_syntax_pack_free(syntax);
    if (result)
        goto fail;
    runtime->image = gg_rule_image_map(runtime->image_fd,
                                       runtime->image_size);
    if (runtime->image == MAP_FAILED) {
        runtime->image = NULL;
        result = -EINVAL;
        goto fail;
    }
    result = gg_engine_init(&runtime->engine, runtime->image);
    if (result)
        goto fail;
    return 0;

fail:
    gg_rule_runtime_destroy(runtime);
    return result;
}

int gg_rule_runtime_init(struct gg_rule_runtime *runtime,
                         const uint8_t *source, size_t source_size,
                         struct gg_diagnostics *diagnostics)
{
    return init_source(runtime, "embedded-rules.ggr", source, source_size,
                       diagnostics);
}

int gg_rule_runtime_init_verified(
    struct gg_rule_runtime *runtime, int pack_fd,
    const uint8_t public_key[GG_PUBLIC_KEY_SIZE], uint64_t minimum_revision,
    struct gg_diagnostics *diagnostics)
{
    struct gg_verified_source verified = {0};
    int result;
    if (!runtime || !public_key || !diagnostics)
        return -EINVAL;
    memset(runtime, 0, sizeof(*runtime));
    runtime->image_fd = -1;
    result = gg_pack_verify_fd(pack_fd, public_key, minimum_revision,
                               &verified, diagnostics);
    if (!result)
        result = init_source(runtime, verified.source_name, verified.source,
                             verified.source_size, diagnostics);
    if (!result) {
        runtime->revision = verified.revision;
        memcpy(runtime->source_hash, verified.content_hash,
               sizeof(runtime->source_hash));
    }
    gg_verified_source_free(&verified);
    return result;
}

void gg_rule_runtime_destroy(struct gg_rule_runtime *runtime)
{
    if (!runtime)
        return;
    gg_engine_destroy(&runtime->engine);
    if (runtime->image)
        gg_rule_image_unmap(runtime->image, runtime->image_size);
    if (runtime->image_fd >= 0)
        close(runtime->image_fd);
    memset(runtime, 0, sizeof(*runtime));
    runtime->image_fd = -1;
}

static int observe(struct gg_rule_runtime *runtime,
                   const struct gg_event_view *view,
                   gg_match_fn callback, void *context)
{
    if (!runtime)
        return -EINVAL;
    if (!runtime->image)
        return 0;
    return gg_engine_observe(&runtime->engine, view, callback, context);
}

int gg_rule_runtime_observe_file(struct gg_rule_runtime *runtime,
                                 const struct file_event *event,
                                 const struct gg_process_context *process,
                                 gg_match_fn callback, void *context)
{
    struct gg_event_view view;
    struct gg_event_scratch scratch;
    int result = gg_event_from_file(event, &view, &scratch);
    if (!result)
        gg_event_apply_process_context(&view, process);
    return result ? result : observe(runtime, &view, callback, context);
}

int gg_rule_runtime_observe_process(struct gg_rule_runtime *runtime,
                                    const struct process_event *event,
                                    const struct gg_process_context *process,
                                    gg_match_fn callback, void *context)
{
    struct gg_event_view view;
    struct gg_event_scratch scratch;
    int result = gg_event_from_process(event, &view, &scratch);
    if (!result && event->type == PROCESS_EXEC_BLOCKED && process) {
        struct gg_process_context parent = {
            .parent_name = process->parent_name,
            .parent_path = process->parent_path,
        };
        gg_event_apply_process_context(&view, &parent);
    } else if (!result) {
        gg_event_apply_process_context(&view, process);
    }
    return result ? result : observe(runtime, &view, callback, context);
}

int gg_rule_runtime_observe_memory(struct gg_rule_runtime *runtime,
                                   const struct process_memory_event *event,
                                   const struct gg_process_context *process,
                                   gg_match_fn callback, void *context)
{
    struct gg_event_view view;
    struct gg_event_scratch scratch;
    int result = gg_event_from_memory(event, &view, &scratch);
    if (!result)
        gg_event_apply_process_context(&view, process);
    return result ? result : observe(runtime, &view, callback, context);
}

int gg_rule_runtime_observe_network(struct gg_rule_runtime *runtime,
                                    const struct network_event *event,
                                    const struct gg_process_context *process,
                                    gg_match_fn callback, void *context)
{
    struct gg_event_view view;
    struct gg_event_scratch scratch;
    int result = gg_event_from_network(event, &view, &scratch);
    if (!result)
        gg_event_apply_process_context(&view, process);
    return result ? result : observe(runtime, &view, callback, context);
}
