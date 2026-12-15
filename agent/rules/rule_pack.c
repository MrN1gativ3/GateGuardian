#define _GNU_SOURCE
#include "rules_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define GG_PACK_HEADER_SIZE 76u
#define GG_PACK_MIN_SIZE (GG_PACK_HEADER_SIZE + GG_SIGNATURE_SIZE)
#define GG_PACK_MAX_MANIFEST_SIZE 423u

/* The envelope never serializes a C struct. Integers use little-endian fixed
 * widths, followed by five length-delimited manifest strings, source bytes,
 * and a 64-byte Ed25519 signature over every preceding byte. */
enum header_offset {
    H_MAGIC = 0, H_FORMAT = 4, H_LANGUAGE = 6, H_REVISION = 8,
    H_TOTAL_SIZE = 16, H_SOURCE_SIZE = 24, H_MANIFEST_SIZE = 28,
    H_SOURCE_NAME_SIZE = 32, H_IDENTIFIER_SIZE = 34, H_SIGNER_SIZE = 36,
    H_CREATED_SIZE = 38, H_MODIFIED_SIZE = 40, H_RESERVED = 42,
    H_CONTENT_HASH = 44,
};

static void diagnostic(struct gg_diagnostics *diagnostics, const char *format, ...)
{
    va_list arguments;
    struct gg_diagnostic *item;
    if (!diagnostics || diagnostics->count >= GG_MAX_DIAGNOSTICS)
        return;
    item = &diagnostics->items[diagnostics->count++];
    memset(item, 0, sizeof(*item));
    item->level = GG_DIAGNOSTIC_ERROR;
    va_start(arguments, format);
    vsnprintf(item->message, sizeof(item->message), format, arguments);
    va_end(arguments);
}

static void put16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *bytes, uint32_t value)
{
    size_t index;
    for (index = 0; index < 4; index++)
        bytes[index] = (uint8_t)(value >> (index * 8));
}

static void put64(uint8_t *bytes, uint64_t value)
{
    size_t index;
    for (index = 0; index < 8; index++)
        bytes[index] = (uint8_t)(value >> (index * 8));
}

static uint16_t get16(const uint8_t *bytes)
{
    return (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
}

static uint32_t get32(const uint8_t *bytes)
{
    uint32_t value = 0;
    size_t index;
    for (index = 0; index < 4; index++)
        value |= (uint32_t)bytes[index] << (index * 8);
    return value;
}

static uint64_t get64(const uint8_t *bytes)
{
    uint64_t value = 0;
    size_t index;
    for (index = 0; index < 8; index++)
        value |= (uint64_t)bytes[index] << (index * 8);
    return value;
}

static int date_value(const char *date)
{
    static const int days[] = {31, 28, 31, 30, 31, 30,
                              31, 31, 30, 31, 30, 31};
    int year, month, day, maximum;
    size_t index;
    if (!date || strlen(date) != 10 || date[4] != '-' || date[7] != '-')
        return 0;
    for (index = 0; index < 10; index++)
        if (index != 4 && index != 7 && (date[index] < '0' || date[index] > '9'))
            return 0;
    year = (date[0] - '0') * 1000 + (date[1] - '0') * 100 +
           (date[2] - '0') * 10 + date[3] - '0';
    month = (date[5] - '0') * 10 + date[6] - '0';
    day = (date[8] - '0') * 10 + date[9] - '0';
    if (!year || month < 1 || month > 12)
        return 0;
    maximum = days[month - 1];
    if (month == 2 && (year % 400 == 0 || (year % 4 == 0 && year % 100 != 0)))
        maximum++;
    if (day < 1 || day > maximum)
        return 0;
    return year * 10000 + month * 100 + day;
}

static int sha256(const uint8_t *bytes, size_t size,
                  uint8_t output[GG_CONTENT_HASH_SIZE])
{
    unsigned output_size = 0;
    return EVP_Digest(bytes, size, output, &output_size, EVP_sha256(), NULL) == 1 &&
           output_size == GG_CONTENT_HASH_SIZE ? 0 : -EIO;
}

static int sign_bytes(const uint8_t key[GG_SECRET_KEY_SIZE],
                      const uint8_t *bytes, size_t size,
                      uint8_t signature[GG_SIGNATURE_SIZE])
{
    EVP_PKEY *private_key = EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, NULL, key, GG_SECRET_KEY_SIZE);
    EVP_MD_CTX *context = private_key ? EVP_MD_CTX_new() : NULL;
    size_t signature_size = GG_SIGNATURE_SIZE;
    int result = -EIO;
    if (context && EVP_DigestSignInit(context, NULL, NULL, NULL, private_key) == 1 &&
        EVP_DigestSign(context, signature, &signature_size, bytes, size) == 1 &&
        signature_size == GG_SIGNATURE_SIZE)
        result = 0;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(private_key);
    return result;
}

static int verify_bytes(const uint8_t key[GG_PUBLIC_KEY_SIZE],
                        const uint8_t *bytes, size_t size,
                        const uint8_t signature[GG_SIGNATURE_SIZE])
{
    EVP_PKEY *public_key = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, NULL, key, GG_PUBLIC_KEY_SIZE);
    EVP_MD_CTX *context = public_key ? EVP_MD_CTX_new() : NULL;
    int valid = context &&
        EVP_DigestVerifyInit(context, NULL, NULL, NULL, public_key) == 1 &&
        EVP_DigestVerify(context, signature, GG_SIGNATURE_SIZE, bytes, size) == 1;
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(public_key);
    return valid ? 0 : -EBADMSG;
}

static int write_all(int fd, const uint8_t *bytes, size_t size)
{
    size_t written = 0;
    while (written < size) {
        ssize_t result = pwrite(fd, bytes + written, size - written, written);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0)
            return -EIO;
        written += (size_t)result;
    }
    return 0;
}

int gg_pack_write(const char *source_name, const uint8_t *source,
                  size_t source_size, const struct gg_pack_manifest *manifest,
                  const uint8_t secret_key[GG_SECRET_KEY_SIZE], int output_fd,
                  struct gg_diagnostics *diagnostics)
{
    size_t name_size, identifier_size, signer_size, created_size, modified_size;
    size_t manifest_size, signed_size, total_size, offset;
    uint8_t *bytes;
    int result = -EINVAL;

    if (!source_name || !source || !source_size || !manifest || !secret_key ||
        output_fd < 0 || !manifest->identifier || !manifest->signer ||
        !date_value(manifest->created) || !date_value(manifest->modified) ||
        date_value(manifest->modified) < date_value(manifest->created))
        goto invalid;
    name_size = strlen(source_name);
    identifier_size = strlen(manifest->identifier);
    signer_size = strlen(manifest->signer);
    created_size = strlen(manifest->created);
    modified_size = strlen(manifest->modified);
    if (manifest->language_version != 1 || !manifest->revision ||
        !name_size || name_size > GG_PACK_SOURCE_NAME_SIZE ||
        !identifier_size || identifier_size > GG_PACK_IDENTIFIER_SIZE ||
        !signer_size || signer_size > GG_PACK_SIGNER_SIZE ||
        source_size > GG_PACK_MAX_SOURCE_SIZE)
        goto invalid;
    manifest_size = name_size + identifier_size + signer_size +
                    created_size + modified_size;
    signed_size = GG_PACK_HEADER_SIZE + manifest_size + source_size;
    if (signed_size > SIZE_MAX - GG_SIGNATURE_SIZE)
        goto invalid;
    total_size = signed_size + GG_SIGNATURE_SIZE;
    bytes = calloc(1, total_size);
    if (!bytes)
        return -ENOMEM;
    memcpy(bytes + H_MAGIC, "GGP1", 4);
    put16(bytes + H_FORMAT, 1);
    put16(bytes + H_LANGUAGE, (uint16_t)manifest->language_version);
    put64(bytes + H_REVISION, manifest->revision);
    put64(bytes + H_TOTAL_SIZE, total_size);
    put32(bytes + H_SOURCE_SIZE, (uint32_t)source_size);
    put32(bytes + H_MANIFEST_SIZE, (uint32_t)manifest_size);
    put16(bytes + H_SOURCE_NAME_SIZE, (uint16_t)name_size);
    put16(bytes + H_IDENTIFIER_SIZE, (uint16_t)identifier_size);
    put16(bytes + H_SIGNER_SIZE, (uint16_t)signer_size);
    put16(bytes + H_CREATED_SIZE, (uint16_t)created_size);
    put16(bytes + H_MODIFIED_SIZE, (uint16_t)modified_size);
    offset = GG_PACK_HEADER_SIZE;
#define COPY_FIELD(value, length) do { \
    memcpy(bytes + offset, (value), (length)); offset += (length); \
} while (0)
    COPY_FIELD(source_name, name_size);
    COPY_FIELD(manifest->identifier, identifier_size);
    COPY_FIELD(manifest->signer, signer_size);
    COPY_FIELD(manifest->created, created_size);
    COPY_FIELD(manifest->modified, modified_size);
    COPY_FIELD(source, source_size);
#undef COPY_FIELD
    if (sha256(source, source_size, bytes + H_CONTENT_HASH) ||
        sign_bytes(secret_key, bytes, signed_size, bytes + signed_size)) {
        result = -EIO;
        goto done;
    }
    if (ftruncate(output_fd, 0)) {
        result = -errno;
        goto done;
    }
    result = write_all(output_fd, bytes, total_size);
    if (result)
        goto done;
    result = 0;
done:
    free(bytes);
    if (result)
        diagnostic(diagnostics, "cannot create signed rule pack");
    return result;
invalid:
    diagnostic(diagnostics, "invalid rule-pack input");
    return -EINVAL;
}

static int read_pack(int fd, uint8_t **out, size_t *out_size,
                     struct gg_diagnostics *diagnostics)
{
    struct stat before, after;
    uint8_t *bytes;
    size_t read_size = 0;
    /* Verification consumes the caller's already-open descriptor. This keeps
     * a path replacement from changing the bytes selected for activation. */
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) ||
        before.st_uid != geteuid() || (before.st_mode & 0022) ||
        before.st_size < (off_t)GG_PACK_MIN_SIZE ||
        before.st_size > (off_t)(GG_PACK_MIN_SIZE + GG_PACK_MAX_MANIFEST_SIZE +
                                 GG_PACK_MAX_SOURCE_SIZE)) {
        diagnostic(diagnostics, "unsafe or invalid rule-pack file");
        return -EPERM;
    }
    bytes = malloc((size_t)before.st_size);
    if (!bytes)
        return -ENOMEM;
    while (read_size < (size_t)before.st_size) {
        ssize_t result = pread(fd, bytes + read_size,
                               (size_t)before.st_size - read_size, read_size);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0) {
            free(bytes);
            diagnostic(diagnostics, "cannot read complete rule pack");
            return -EIO;
        }
        read_size += (size_t)result;
    }
    if (fstat(fd, &after) || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec) {
        free(bytes);
        diagnostic(diagnostics, "rule pack changed while being read");
        return -ESTALE;
    }
    *out = bytes;
    *out_size = read_size;
    return 0;
}

static char *copy_text(uint8_t **destination, const uint8_t **source,
                       size_t size)
{
    char *result = (char *)*destination;
    memcpy(*destination, *source, size);
    (*destination)[size] = 0;
    *destination += size + 1;
    *source += size;
    return result;
}

int gg_pack_verify_fd(int fd,
                      const uint8_t public_key[GG_PUBLIC_KEY_SIZE],
                      uint64_t minimum_revision,
                      struct gg_verified_source *out,
                      struct gg_diagnostics *diagnostics)
{
    uint8_t *bytes = NULL, hash[GG_CONTENT_HASH_SIZE], *storage, *destination;
    const uint8_t *cursor, *source;
    size_t size = 0, source_size, manifest_size, signed_size, storage_size;
    size_t name_size, identifier_size, signer_size, created_size, modified_size;
    uint64_t revision, total_size;
    uint16_t language;
    int result;

    if (!public_key || !out || fd < 0)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    result = read_pack(fd, &bytes, &size, diagnostics);
    if (result)
        return result;
    language = get16(bytes + H_LANGUAGE);
    revision = get64(bytes + H_REVISION);
    total_size = get64(bytes + H_TOTAL_SIZE);
    source_size = get32(bytes + H_SOURCE_SIZE);
    manifest_size = get32(bytes + H_MANIFEST_SIZE);
    name_size = get16(bytes + H_SOURCE_NAME_SIZE);
    identifier_size = get16(bytes + H_IDENTIFIER_SIZE);
    signer_size = get16(bytes + H_SIGNER_SIZE);
    created_size = get16(bytes + H_CREATED_SIZE);
    modified_size = get16(bytes + H_MODIFIED_SIZE);
    if (memcmp(bytes + H_MAGIC, "GGP1", 4) || get16(bytes + H_FORMAT) != 1 ||
        language != 1 || get16(bytes + H_RESERVED) || total_size != size ||
        !source_size || source_size > GG_PACK_MAX_SOURCE_SIZE ||
        !name_size || name_size > GG_PACK_SOURCE_NAME_SIZE ||
        !identifier_size || identifier_size > GG_PACK_IDENTIFIER_SIZE ||
        !signer_size || signer_size > GG_PACK_SIGNER_SIZE ||
        created_size != 10 || modified_size != 10 ||
        manifest_size != name_size + identifier_size + signer_size +
                         created_size + modified_size ||
        GG_PACK_HEADER_SIZE + manifest_size + source_size + GG_SIGNATURE_SIZE != size ||
        revision < minimum_revision) {
        result = -EINVAL;
        diagnostic(diagnostics, revision < minimum_revision ?
                   "rule-pack revision rollback" : "invalid rule-pack envelope");
        goto done;
    }
    signed_size = size - GG_SIGNATURE_SIZE;
    source = bytes + GG_PACK_HEADER_SIZE + manifest_size;
    if (sha256(source, source_size, hash) ||
        CRYPTO_memcmp(hash, bytes + H_CONTENT_HASH, sizeof(hash)) ||
        verify_bytes(public_key, bytes, signed_size, bytes + signed_size)) {
        result = -EBADMSG;
        diagnostic(diagnostics, "rule-pack signature or content hash is invalid");
        goto done;
    }
    cursor = bytes + GG_PACK_HEADER_SIZE;
    storage_size = name_size + identifier_size + signer_size + created_size +
                   modified_size + source_size + 6;
    storage = malloc(storage_size);
    if (!storage) {
        result = -ENOMEM;
        goto done;
    }
    destination = storage;
    out->source_name = copy_text(&destination, &cursor, name_size);
    out->identifier = copy_text(&destination, &cursor, identifier_size);
    out->signer = copy_text(&destination, &cursor, signer_size);
    out->created = copy_text(&destination, &cursor, created_size);
    out->modified = copy_text(&destination, &cursor, modified_size);
    out->source = destination;
    memcpy(out->source, source, source_size);
    out->source[source_size] = 0;
    out->source_size = source_size;
    out->language_version = language;
    out->revision = revision;
    memcpy(out->content_hash, hash, sizeof(hash));
    out->storage = storage;
    if (!date_value(out->created) || !date_value(out->modified) ||
        date_value(out->modified) < date_value(out->created)) {
        gg_verified_source_free(out);
        result = -EINVAL;
        diagnostic(diagnostics, "invalid rule-pack manifest date");
        goto done;
    }
    result = 0;
done:
    free(bytes);
    return result;
}

void gg_verified_source_free(struct gg_verified_source *source)
{
    if (!source)
        return;
    free(source->storage);
    memset(source, 0, sizeof(*source));
}

int gg_rule_image_seal(const struct gg_rule_image *image, int *sealed_fd,
                       size_t *sealed_size,
                       struct gg_diagnostics *diagnostics)
{
    int fd, actual;
    int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    if (!image || !sealed_fd || !sealed_size || !image->total_size)
        return -EINVAL;
    *sealed_fd = -1;
    *sealed_size = 0;
    fd = memfd_create("gateguardian-rules", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0 || ftruncate(fd, image->total_size) ||
        write_all(fd, (const uint8_t *)image, image->total_size) ||
        fcntl(fd, F_ADD_SEALS, seals)) {
        if (fd >= 0)
            close(fd);
        diagnostic(diagnostics, "cannot seal compiled rule image");
        return -EIO;
    }
    actual = fcntl(fd, F_GET_SEALS);
    if (actual < 0 || (actual & seals) != seals) {
        close(fd);
        diagnostic(diagnostics, "compiled rule image seals are incomplete");
        return -EIO;
    }
    *sealed_fd = fd;
    *sealed_size = image->total_size;
    return 0;
}

const struct gg_rule_image *gg_rule_image_map(int sealed_fd, size_t sealed_size)
{
    const struct gg_rule_image *image;
    struct stat status;
    void *mapped;
    int actual;
    int required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    actual = sealed_fd < 0 ? -1 : fcntl(sealed_fd, F_GET_SEALS);
    if (sealed_fd < 0 || sealed_size < sizeof(struct gg_rule_image) ||
        fstat(sealed_fd, &status) || status.st_size != (off_t)sealed_size ||
        actual < 0 || (actual & required) != required) {
        errno = EPERM;
        return MAP_FAILED;
    }
    mapped = mmap(NULL, sealed_size, PROT_READ, MAP_SHARED, sealed_fd, 0);
    if (mapped == MAP_FAILED)
        return MAP_FAILED;
    image = mapped;
    if (image->magic != GG_RULE_IMAGE_MAGIC || image->version != GG_RULE_IMAGE_VERSION ||
        image->total_size != sealed_size || image->rule_count > GG_MAX_RULES ||
        image->step_count > GG_MAX_RULES * GG_MAX_RULE_STEPS ||
        image->node_count > GG_MAX_RULES * GG_MAX_RULE_STEPS *
                            GG_MAX_EXPRESSION_NODES ||
        image->rules_offset < sizeof(*image) ||
        image->rules_offset > image->steps_offset ||
        image->steps_offset > image->nodes_offset ||
        image->nodes_offset > image->exec_policy_offset ||
        image->exec_policy_offset > image->strings_offset ||
        image->strings_offset > sealed_size ||
        image->rule_count > (image->steps_offset - image->rules_offset) /
                            sizeof(struct gg_compiled_rule) ||
        image->step_count > (image->nodes_offset - image->steps_offset) /
                            sizeof(struct gg_compiled_step) ||
        image->node_count > (image->exec_policy_offset - image->nodes_offset) /
                            sizeof(struct gg_compiled_expression) ||
        image->exec_policy_count > GG_EXEC_POLICY_MAX_RULES ||
        image->exec_policy_count >
            (image->strings_offset - image->exec_policy_offset) /
            sizeof(struct gg_exec_policy_rule) ||
        image->strings_size != sealed_size - image->strings_offset) {
        munmap(mapped, sealed_size);
        errno = EBADMSG;
        return MAP_FAILED;
    }
    return image;
}

void gg_rule_image_unmap(const struct gg_rule_image *image, size_t sealed_size)
{
    if (image && image != MAP_FAILED && sealed_size)
        munmap((void *)image, sealed_size);
}
