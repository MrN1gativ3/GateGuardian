#define _GNU_SOURCE
#include "rules_internal.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint8_t source[] =
    "version 1; rule PACK_TEST {"
    " Metadata { id \"GGR-TEST-0001\"; author \"GateGuardian\";"
    " severity high; confidence high; mitre []; }"
    " Match process { operation = \"exec\"; } Action { alert; } }";

static void make_keys(uint8_t public_key[GG_PUBLIC_KEY_SIZE],
                      uint8_t secret_key[GG_SECRET_KEY_SIZE])
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *key = NULL;
    size_t public_size = GG_PUBLIC_KEY_SIZE;
    size_t secret_size = GG_SECRET_KEY_SIZE;
    assert(context && EVP_PKEY_keygen_init(context) == 1);
    assert(EVP_PKEY_keygen(context, &key) == 1);
    assert(EVP_PKEY_get_raw_public_key(key, public_key, &public_size) == 1);
    assert(EVP_PKEY_get_raw_private_key(key, secret_key, &secret_size) == 1);
    assert(public_size == GG_PUBLIC_KEY_SIZE && secret_size == GG_SECRET_KEY_SIZE);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(context);
}

static int temporary_file(void)
{
    char path[] = "/tmp/gateguardian-pack-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(unlink(path) == 0);
    assert(fchmod(fd, 0600) == 0);
    return fd;
}

static struct gg_pack_manifest manifest(uint64_t revision)
{
    return (struct gg_pack_manifest){
        .language_version = 1,
        .identifier = "gateguardian.default",
        .revision = revision,
        .created = "2026-10-05",
        .modified = "2026-10-05",
        .signer = "test-key",
    };
}

static void write_pack(int fd, const uint8_t secret_key[GG_SECRET_KEY_SIZE],
                       uint64_t revision)
{
    struct gg_pack_manifest value = manifest(revision);
    struct gg_diagnostics diagnostics = {0};
    assert(gg_pack_write("default.ggr", source, sizeof(source) - 1, &value,
                         secret_key, fd, &diagnostics) == 0);
}

static void test_valid_pack_and_rejections(void)
{
    uint8_t public_key[GG_PUBLIC_KEY_SIZE], secret_key[GG_SECRET_KEY_SIZE];
    uint8_t wrong_public[GG_PUBLIC_KEY_SIZE], wrong_secret[GG_SECRET_KEY_SIZE];
    struct gg_verified_source verified = {0};
    struct gg_diagnostics diagnostics = {0};
    int fd = temporary_file();
    struct stat status;

    make_keys(public_key, secret_key);
    make_keys(wrong_public, wrong_secret);
    write_pack(fd, secret_key, 7);
    assert(gg_pack_verify_fd(fd, public_key, 7, &verified, &diagnostics) == 0);
    assert(verified.revision == 7);
    assert(verified.source_size == sizeof(source) - 1);
    assert(memcmp(verified.source, source, verified.source_size) == 0);
    assert(strcmp(verified.identifier, "gateguardian.default") == 0);
    gg_verified_source_free(&verified);

    assert(gg_pack_verify_fd(fd, public_key, 8, &verified, &diagnostics) != 0);
    assert(gg_pack_verify_fd(fd, wrong_public, 0, &verified, &diagnostics) != 0);
    assert(fstat(fd, &status) == 0);
    assert(ftruncate(fd, status.st_size - 1) == 0);
    assert(gg_pack_verify_fd(fd, public_key, 0, &verified, &diagnostics) != 0);
    close(fd);
}

static void test_mutation_and_file_checks(void)
{
    uint8_t public_key[GG_PUBLIC_KEY_SIZE], secret_key[GG_SECRET_KEY_SIZE];
    struct gg_verified_source verified = {0};
    struct gg_diagnostics diagnostics = {0};
    uint8_t byte;
    int pipe_fds[2];
    int fd = temporary_file();
    struct stat status;
    off_t offsets[] = {0, 4, 6, 8, 16, 24, 28, 32, 34,
                       36, 38, 40, 42, 44, 76, 0, 0};
    size_t index;

    make_keys(public_key, secret_key);
    write_pack(fd, secret_key, 1);
    assert(fstat(fd, &status) == 0);
    offsets[15] = status.st_size - GG_SIGNATURE_SIZE - 1;
    offsets[16] = status.st_size - 1;
    for (index = 0; index < sizeof(offsets) / sizeof(offsets[0]); index++) {
        uint8_t original;
        assert(pread(fd, &original, 1, offsets[index]) == 1);
        byte = original ^ 1;
        assert(pwrite(fd, &byte, 1, offsets[index]) == 1);
        assert(gg_pack_verify_fd(fd, public_key, 0,
                                 &verified, &diagnostics) != 0);
        assert(pwrite(fd, &original, 1, offsets[index]) == 1);
    }
    close(fd);

    fd = temporary_file();
    write_pack(fd, secret_key, 1);
    assert(fchmod(fd, 0660) == 0);
    assert(gg_pack_verify_fd(fd, public_key, 0, &verified, &diagnostics) != 0);
    close(fd);

    assert(pipe(pipe_fds) == 0);
    assert(gg_pack_verify_fd(pipe_fds[0], public_key, 0,
                             &verified, &diagnostics) != 0);
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

static void test_manifest_dates(void)
{
    uint8_t public_key[GG_PUBLIC_KEY_SIZE], secret_key[GG_SECRET_KEY_SIZE];
    struct gg_diagnostics diagnostics = {0};
    struct gg_pack_manifest value = manifest(1);
    int fd = temporary_file();

    make_keys(public_key, secret_key);
    value.created = "2026-19-39";
    assert(gg_pack_write("default.ggr", source, sizeof(source) - 1, &value,
                         secret_key, fd, &diagnostics) != 0);
    value.created = "2026-10-06";
    value.modified = "2026-10-05";
    assert(gg_pack_write("default.ggr", source, sizeof(source) - 1, &value,
                         secret_key, fd, &diagnostics) != 0);
    value.created = "2026-10-05";
    value.language_version = UINT32_MAX;
    assert(gg_pack_write("default.ggr", source, sizeof(source) - 1, &value,
                         secret_key, fd, &diagnostics) != 0);
    close(fd);
}

static void test_sealed_image(void)
{
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    const struct gg_rule_image *mapped;
    struct gg_diagnostics diagnostics = {0};
    int fd = -1;
    size_t size = 0;

    assert(gg_rules_parse("default.ggr", source, sizeof(source) - 1,
                          &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    assert(gg_rule_image_seal(image, &fd, &size, &diagnostics) == 0);
    mapped = gg_rule_image_map(fd, size);
    assert(mapped != MAP_FAILED);
    assert(gg_rule_image_rule_count(mapped) == 1);
    assert(mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED,
                fd, 0) == MAP_FAILED);
    assert(errno == EPERM);
    assert(pwrite(fd, "x", 1, 0) == -1);
    assert(errno == EPERM);
    gg_rule_image_unmap(mapped, size);
    close(fd);
    gg_rule_image_free(image);
}

static void test_invalid_sealed_image(void)
{
    const struct gg_rule_image *mapped;
    int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int fd = memfd_create("invalid-rules", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(fd >= 0);
    assert(ftruncate(fd, 4096) == 0);
    assert(fcntl(fd, F_ADD_SEALS, seals) == 0);
    mapped = gg_rule_image_map(fd, 4096);
    assert(mapped == MAP_FAILED);
    close(fd);
}

static void test_unsealed_image(void)
{
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    const struct gg_rule_image *mapped;
    struct gg_diagnostics diagnostics = {0};
    int fd = temporary_file();

    assert(gg_rules_parse("default.ggr", source, sizeof(source) - 1,
                          &syntax, &diagnostics) == 0);
    assert(gg_rules_compile(syntax, &image, &diagnostics) == 0);
    gg_syntax_pack_free(syntax);
    assert(pwrite(fd, image, image->total_size, 0) == image->total_size);
    mapped = gg_rule_image_map(fd, image->total_size);
    assert(mapped == MAP_FAILED);
    close(fd);
    gg_rule_image_free(image);
}

int main(void)
{
    test_valid_pack_and_rejections();
    test_mutation_and_file_checks();
    test_manifest_dates();
    test_sealed_image();
    test_invalid_sealed_image();
    test_unsealed_image();
    puts("PASS: signed packs, rollback checks, and sealed rule images");
    return 0;
}
