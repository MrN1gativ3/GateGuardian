#include "rule_runtime.h"

#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void make_keys(uint8_t public_key[GG_PUBLIC_KEY_SIZE],
                      uint8_t secret_key[GG_SECRET_KEY_SIZE])
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *key = NULL;
    size_t public_size = GG_PUBLIC_KEY_SIZE, secret_size = GG_SECRET_KEY_SIZE;
    assert(context && EVP_PKEY_keygen_init(context) == 1);
    assert(EVP_PKEY_keygen(context, &key) == 1);
    assert(EVP_PKEY_get_raw_public_key(key, public_key, &public_size) == 1);
    assert(EVP_PKEY_get_raw_private_key(key, secret_key, &secret_size) == 1);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(context);
}

static void count_match(const struct gg_rule_match *match, void *opaque)
{
    size_t *count = opaque;
    assert(match->identifier_size == strlen("exec_rule"));
    assert(match->author_size == strlen("GateGuardian"));
    assert(memcmp(match->author, "GateGuardian", match->author_size) == 0);
    (*count)++;
}

int main(void)
{
    static const uint8_t source[] =
        "version 1; rule exec_rule {"
        " Metadata { id \"GGR-TEST-0001\"; author \"GateGuardian\";"
        " severity low; confidence high; mitre []; }"
        " Match process { process.path = \"/tmp/blocked\";"
        " operation = \"exec\"; } Action { alert; } }";
    struct gg_rule_runtime runtime = {.image_fd = -1};
    struct process_event event = {
        .timestamp = 1, .type = PROCESS_EXEC,
        .tgid = 10, .process_start_ns = 20,
    };
    struct gg_diagnostics diagnostics = {0};
    size_t matches = 0;

    strcpy(event.comm, "tool");
    strcpy(event.filename, "/tmp/blocked");
    assert(gg_rule_runtime_observe_process(&runtime, &event, NULL,
                                           count_match, &matches) == 0);
    assert(matches == 0);
    assert(gg_rule_runtime_init(&runtime, source, sizeof(source) - 1,
                                &diagnostics) == 0);
    assert(gg_rule_runtime_observe_process(&runtime, &event, NULL,
                                           count_match, &matches) == 1);
    assert(matches == 1);
    {
        static const uint8_t caller_path[] = "/usr/bin/python";
        struct gg_process_context caller = {
            .path = {caller_path, sizeof(caller_path) - 1},
        };
        event.type = PROCESS_EXEC_BLOCKED;
        event.timestamp++;
        event.tgid++;
        event.process_start_ns++;
        assert(gg_rule_runtime_observe_process(&runtime, &event, &caller,
                                               count_match, &matches) == 1);
        assert(matches == 2);
    }
    assert(runtime.image != NULL);
    assert(runtime.source_hash[0] != 0 || runtime.source_hash[1] != 0);
    gg_rule_runtime_destroy(&runtime);

    uint8_t public_key[GG_PUBLIC_KEY_SIZE], secret_key[GG_SECRET_KEY_SIZE];
    struct gg_pack_manifest manifest = {
        .language_version = 1, .identifier = "test-pack", .revision = 7,
        .created = "2026-10-06", .modified = "2026-10-06",
        .signer = "test",
    };
    char path[] = "/tmp/gateguardian-runtime-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && unlink(path) == 0 && fchmod(fd, 0600) == 0);
    make_keys(public_key, secret_key);
    assert(gg_pack_write("test.ggr", source, sizeof(source) - 1, &manifest,
                         secret_key, fd, &diagnostics) == 0);
    assert(gg_rule_runtime_init_verified(&runtime, fd, public_key, 7,
                                         &diagnostics) == 0);
    assert(runtime.revision == 7);
    gg_rule_runtime_destroy(&runtime);
    assert(gg_rule_runtime_init_verified(&runtime, fd, public_key, 8,
                                         &diagnostics) != 0);
    close(fd);
    puts("PASS: rule runtime compiles, seals, evaluates, and shuts down");
    return 0;
}
