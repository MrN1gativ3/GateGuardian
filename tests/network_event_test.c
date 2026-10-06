#include "../agent/loader/network_events.c"

#include <assert.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    struct network_event event = {
        .type = NETWORK_CONNECT,
        .timestamp = 20,
        .syscall_started_ns = 10,
        .syscall_ret = 0,
        .socket_fd = 4,
        .address_length = sizeof(struct sockaddr_in),
        .address_family = AF_INET,
        .protocol = IPPROTO_TCP,
        .port = htons(443),
    };
    assert(inet_pton(AF_INET, "127.0.0.1", event.address) == 1);
    assert(network_event_handler(NULL, &event, sizeof(event) - 1) == -EINVAL);
    FILE *output = tmpfile();
    assert(output);
    int saved = dup(fileno(stdout));
    assert(saved >= 0);
    assert(dup2(fileno(output), fileno(stdout)) >= 0);
    assert(network_event_handler(NULL, &event, sizeof(event)) == 0);
    event.type = NETWORK_ACCEPT;
    event.address_family = AF_INET6;
    event.address_length = sizeof(struct sockaddr_in6);
    event.scope_id = 2;
    event.syscall_ret = 7;
    assert(inet_pton(AF_INET6, "::1", event.address) == 1);
    assert(network_event_handler(NULL, &event, sizeof(event)) == 0);
    fflush(stdout);
    rewind(output);
    char text[2048] = {0};
    assert(fread(text, 1, sizeof(text) - 1, output) > 0);
    assert(strstr(text, "PROTOCOL=[tcp]"));
    assert(strstr(text, "ADDRESS=[127.0.0.1] PORT=[443]"));
    assert(strstr(text, "SOURCE=[network] OUTCOME=[success]"));
    assert(strstr(text, "ADDRESS=[::1]"));
    assert(strstr(text, "SCOPE_ID=[2] ACCEPTED_FD=[7]"));
    assert(dup2(saved, fileno(stdout)) >= 0);
    close(saved);
    fclose(output);
    event.type = 99;
    assert(network_event_handler(NULL, &event, sizeof(event)) == -EINVAL);
    return 0;
}
