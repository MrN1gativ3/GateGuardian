#include "rules.h"
#include "../loader/rule_files.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void usage(const char *program)
{
    fprintf(stderr,
        "usage:\n"
        "  %s keygen PRIVATE_KEY PUBLIC_KEY\n"
        "  %s sign SOURCE.ggr OUTPUT.ggp PRIVATE_KEY ID REVISION SIGNER YYYY-MM-DD\n"
        "  %s verify PACK.ggp PUBLIC_KEY MINIMUM_REVISION\n",
        program, program, program);
}

static int write_exact(int fd, const void *data, size_t size)
{
    size_t done = 0;
    while (done < size) {
        ssize_t result = write(fd, (const char *)data + done, size - done);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0)
            return -1;
        done += (size_t)result;
    }
    return fsync(fd);
}

static int create_key(const char *path, const uint8_t *key, size_t size)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                  0600);
    int created = fd >= 0;
    int result = created ? write_exact(fd, key, size) : -1;
    if (fd >= 0 && close(fd))
        result = -1;
    if (result && created)
        unlink(path);
    return result;
}

static int keygen(const char *private_path, const char *public_path)
{
    uint8_t private_key[GG_SECRET_KEY_SIZE], public_key[GG_PUBLIC_KEY_SIZE];
    size_t private_size = sizeof(private_key), public_size = sizeof(public_key);
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *key = NULL;
    int private_created = 0, result = -1;
    if (context && EVP_PKEY_keygen_init(context) == 1 &&
        EVP_PKEY_keygen(context, &key) == 1 &&
        EVP_PKEY_get_raw_private_key(key, private_key, &private_size) == 1 &&
        EVP_PKEY_get_raw_public_key(key, public_key, &public_size) == 1 &&
        private_size == sizeof(private_key) && public_size == sizeof(public_key) &&
        !create_key(private_path, private_key, sizeof(private_key))) {
        private_created = 1;
        if (!create_key(public_path, public_key, sizeof(public_key)))
            result = 0;
    }
    if (result && private_created)
        unlink(private_path);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(context);
    OPENSSL_cleanse(private_key, sizeof(private_key));
    return result;
}

static int read_source(const char *path, uint8_t **source, size_t *source_size)
{
    struct stat before, after;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    size_t done = 0;
    *source = NULL;
    *source_size = 0;
    if (fd < 0 || fstat(fd, &before) || !S_ISREG(before.st_mode) ||
        before.st_size <= 0 || before.st_size > GG_PACK_MAX_SOURCE_SIZE)
        goto fail;
    *source = malloc((size_t)before.st_size);
    if (!*source)
        goto fail;
    while (done < (size_t)before.st_size) {
        ssize_t bytes = pread(fd, *source + done,
                              (size_t)before.st_size - done, (off_t)done);
        if (bytes < 0 && errno == EINTR)
            continue;
        if (bytes <= 0)
            goto fail;
        done += (size_t)bytes;
    }
    if (fstat(fd, &after) || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec)
        goto fail;
    close(fd);
    *source_size = done;
    return 0;
fail:
    if (fd >= 0)
        close(fd);
    free(*source);
    *source = NULL;
    return -1;
}

static void print_diagnostics(const struct gg_diagnostics *diagnostics)
{
    for (size_t index = 0; index < diagnostics->count; index++)
        fprintf(stderr, "rules:%u:%u: %s\n",
                diagnostics->items[index].location.line,
                diagnostics->items[index].location.column,
                diagnostics->items[index].message);
}

static int sign_pack(const char *source_path, const char *output_path,
                     const char *key_path, const char *identifier,
                     const char *revision_text, const char *signer,
                     const char *date)
{
    uint8_t private_key[GG_SECRET_KEY_SIZE], *source = NULL;
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    struct gg_diagnostics diagnostics = {0};
    struct gg_pack_manifest manifest = {0};
    const char *source_name = strrchr(source_path, '/');
    char *end;
    unsigned long long revision;
    size_t source_size = 0;
    int output = -1, output_created = 0, result = -1;
    errno = 0;
    revision = strtoull(revision_text, &end, 10);
    if (errno || end == revision_text || *end || !revision ||
        gg_rule_key_load(key_path, private_key) ||
        read_source(source_path, &source, &source_size))
        goto done;
    if (gg_rules_parse(source_path, source, source_size, &syntax, &diagnostics) ||
        gg_rules_compile(syntax, &image, &diagnostics)) {
        print_diagnostics(&diagnostics);
        goto done;
    }
    output = open(output_path,
                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (output < 0)
        goto done;
    output_created = 1;
    manifest = (struct gg_pack_manifest){
        .language_version = 1, .identifier = identifier,
        .revision = (uint64_t)revision, .created = date, .modified = date,
        .signer = signer,
    };
    source_name = source_name ? source_name + 1 : source_path;
    result = gg_pack_write(source_name, source, source_size, &manifest,
                           private_key, output, &diagnostics);
    if (result)
        print_diagnostics(&diagnostics);
done:
    if (output >= 0) {
        if ((!result && fsync(output)) || close(output))
            result = -1;
    }
    if (result && output_created)
        unlink(output_path);
    OPENSSL_cleanse(private_key, sizeof(private_key));
    gg_rule_image_free(image);
    gg_syntax_pack_free(syntax);
    free(source);
    return result;
}

static int verify_pack(const char *pack_path, const char *key_path,
                       const char *minimum_text)
{
    uint8_t public_key[GG_PUBLIC_KEY_SIZE];
    struct gg_verified_source source = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    struct gg_diagnostics diagnostics = {0};
    char *end;
    unsigned long long minimum;
    int fd, result;
    errno = 0;
    minimum = strtoull(minimum_text, &end, 10);
    if (errno || end == minimum_text || *end ||
        gg_rule_key_load(key_path, public_key))
        return -1;
    fd = open(pack_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    result = gg_pack_verify_fd(fd, public_key, (uint64_t)minimum,
                               &source, &diagnostics);
    close(fd);
    if (!result)
        result = gg_rules_parse(source.source_name, source.source,
                                source.source_size, &syntax, &diagnostics);
    if (!result)
        result = gg_rules_compile(syntax, &image, &diagnostics);
    if (!result)
        printf("OK %s: id=%s revision=%llu signer=%s source=%s\n", pack_path,
               source.identifier, (unsigned long long)source.revision,
               source.signer, source.source_name);
    else
        print_diagnostics(&diagnostics);
    gg_rule_image_free(image);
    gg_syntax_pack_free(syntax);
    gg_verified_source_free(&source);
    return result;
}

int main(int argc, char **argv)
{
    int result;
    if (argc == 4 && !strcmp(argv[1], "keygen"))
        result = keygen(argv[2], argv[3]);
    else if (argc == 9 && !strcmp(argv[1], "sign"))
        result = sign_pack(argv[2], argv[3], argv[4], argv[5], argv[6],
                           argv[7], argv[8]);
    else if (argc == 5 && !strcmp(argv[1], "verify"))
        result = verify_pack(argv[2], argv[3], argv[4]);
    else {
        usage(argv[0]);
        return 2;
    }
    if (result) {
        fprintf(stderr, "ggrpack: %s\n", strerror(errno ? errno : EINVAL));
        return 1;
    }
    return 0;
}
