#include "rules.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_diagnostics(const char *path,
                              const struct gg_diagnostics *diagnostics)
{
    size_t index;

    for (index = 0; index < diagnostics->count; index++) {
        const struct gg_diagnostic *item = &diagnostics->items[index];
        fprintf(stderr, "%s:%u:%u: %s: %s\n", path,
                item->location.line, item->location.column,
                item->level == GG_DIAGNOSTIC_ERROR ? "error" : "warning",
                item->message);
    }
}

static int read_source(const char *path, uint8_t **data, size_t *size)
{
    FILE *file;
    long length;

    *data = NULL;
    *size = 0;
    file = fopen(path, "rb");
    if (!file)
        goto fail;
    if (fseek(file, 0, SEEK_END) || (length = ftell(file)) <= 0 ||
        (unsigned long)length > GG_PACK_MAX_SOURCE_SIZE ||
        fseek(file, 0, SEEK_SET))
        goto fail;
    *data = malloc((size_t)length);
    if (!*data || fread(*data, 1, (size_t)length, file) != (size_t)length)
        goto fail;
    *size = (size_t)length;
    if (fclose(file) == 0)
        return 0;
    file = NULL;

fail:
    fprintf(stderr, "%s: cannot read rule source: %s\n", path,
            errno ? strerror(errno) : "empty, oversized, or incomplete file");
    if (file)
        fclose(file);
    free(*data);
    *data = NULL;
    *size = 0;
    return -1;
}

static int check_file(const char *path)
{
    struct gg_diagnostics diagnostics = {0};
    struct gg_syntax_pack *syntax = NULL;
    struct gg_rule_image *image = NULL;
    uint8_t *source;
    size_t source_size;
    int result;

    if (read_source(path, &source, &source_size))
        return 1;
    result = gg_rules_parse(path, source, source_size, &syntax, &diagnostics);
    if (!result)
        result = gg_rules_compile(syntax, &image, &diagnostics);
    print_diagnostics(path, &diagnostics);
    if (!result)
        printf("OK %s: %zu rules\n", path,
               gg_rule_image_rule_count(image));
    gg_rule_image_free(image);
    gg_syntax_pack_free(syntax);
    free(source);
    return result != 0;
}

int main(int argc, char **argv)
{
    int result = 0;
    int index;

    if (argc < 2) {
        fprintf(stderr, "usage: %s RULE_FILE.ggr [...]\n", argv[0]);
        return 2;
    }
    for (index = 1; index < argc; index++)
        result |= check_file(argv[index]);
    return result;
}
