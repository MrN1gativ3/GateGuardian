#include "../include/events.h"
#include "network_events.h"
#include "output.h"
#include "normalize.h"
#include "enrichment.h"
#include "alerts.h"
#include "../rules/rule_runtime.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/socket.h>

int network_event_handler(void *ctx, void *data, size_t len)
{
    struct network_event_context *context = ctx;
    if (len != sizeof(struct network_event)) {
        fprintf(stderr, "Invalid network record size: %zu\n", len);
        return -EINVAL;
    }
    const struct network_event *event = data;
    struct normalized_event normalized;
    if (normalize_network_event(event, &normalized)) {
        fprintf(stderr, "Invalid network event type: %u\n", event->type);
        return -EINVAL;
    }
    if (context && context->alerts_only) {
        const struct process_identity *identity = enrichment_lookup(
            context->enrichment, &normalized);
        struct gg_process_context process = {0};
        enrichment_rule_context(context->enrichment, identity, &process);
        return context->rules ? gg_rule_runtime_observe_network(
            context->rules, event, &process, emit_rule_match, context->rules) : 0;
    }
    const char *name;
    const char *role;
    switch (event->type) {
    case NETWORK_CONNECT:
        name = "CONNECT";
        role = "peer";
        break;
    case NETWORK_BIND:
        name = "BIND";
        role = "local";
        break;
    case NETWORK_ACCEPT:
        name = "ACCEPT";
        role = "peer";
        break;
    default:
        fprintf(stderr, "Invalid network event type: %u\n", event->type);
        return -EINVAL;
    }
    const char *family = "UNKNOWN";
    char address[INET6_ADDRSTRLEN] = "unavailable";
    if (!(event->capture_errors & (NETWORK_ADDRESS_ERROR | NETWORK_ADDRESS_NOT_REQUESTED))) {
        if (event->address_family == AF_INET) {
            family = "IPv4";
            if (!inet_ntop(AF_INET, event->address, address, sizeof(address)))
                return -EIO;
        } else if (event->address_family == AF_INET6) {
            family = "IPv6";
            if (!inet_ntop(AF_INET6, event->address, address, sizeof(address)))
                return -EIO;
        }
    }
    const char *result = normalized.outcome == EVENT_OUTCOME_SUCCESS ? "success" :
                         normalized.outcome == EVENT_OUTCOME_PENDING ? "pending" : "error";
    const char *protocol = event->protocol == IPPROTO_TCP ? "tcp" :
                           event->protocol == IPPROTO_UDP ? "udp" : "unavailable";
    printf("%s MONOTONIC_NS=[%" PRIu64 "] SYSCALL_STARTED_NS=[%" PRIu64 "] "
           "PID=[%u] TGID=[%u] UID=[%u] GID=[%u] PROCESS_START_NS=[%" PRIu64 "] "
           "CAPTURE_ERRORS=[%u] PHASE=[completed] SOCKET_FD=[%d] "
           "SYSCALL_RET=[%" PRId64 "] RESULT=[%s] PROTOCOL=[%s] FAMILY=[%s] "
           "ADDRESS_ROLE=[%s] ADDRESS=[%s] PORT=[%u] ADDRESS_LENGTH=[%u]",
           name, event->timestamp, event->syscall_started_ns,
           event->pid, event->tgid, event->uid, event->gid, event->process_start_ns,
           event->capture_errors, event->socket_fd, event->syscall_ret, result,
           protocol, family, role, address, ntohs(event->port), event->address_length);
    print_text_field("COMM", event->comm, sizeof(event->comm));
    if (event->address_family == AF_INET6)
        printf(" SCOPE_ID=[%u]", event->scope_id);
    if (event->type == NETWORK_ACCEPT && event->syscall_ret >= 0)
        printf(" ACCEPTED_FD=[%" PRId64 "]", event->syscall_ret);
    if (event->syscall_ret < 0)
        printf(" ERRNO=[%" PRIu64 "]", (uint64_t)(-(event->syscall_ret + 1)) + 1);
    printf(" SOURCE=[%s] OUTCOME=[%s]", event_source_name(normalized.source),
           event_outcome_name(normalized.outcome));
    const struct process_identity *identity = print_enrichment(
        context ? context->enrichment : NULL, &normalized);
    struct gg_process_context process = {0};
    enrichment_rule_context(context ? context->enrichment : NULL,
                            identity, &process);
    putchar('\n');
    if (context && context->rules) {
        int rule_result = gg_rule_runtime_observe_network(
            context->rules, event, &process, emit_rule_match, context->rules);
        if (rule_result < 0)
            return rule_result;
    }
    return ferror(stdout) ? -EIO : 0;
}
