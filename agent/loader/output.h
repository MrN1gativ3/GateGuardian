#ifndef GATEGUARDIAN_OUTPUT_H
#define GATEGUARDIAN_OUTPUT_H

#include <stddef.h>
#include <stdio.h>

/* Names and paths come from monitored processes. Escape control characters and
 * delimiters so a filename cannot forge another log line or terminal command.
 * The bound also protects against a record without a terminating NUL. */
static inline void print_text_field(const char *label, const char *text, size_t capacity)
{
    printf(" %s=[", label);
    for (size_t i = 0; i < capacity && text[i] != '\0'; i++) {
        unsigned char byte = (unsigned char)text[i];

        if (byte < 0x20 || byte >= 0x7f || byte == '\\' || byte == '[' || byte == ']')
            printf("\\x%02x", byte);
        else
            putchar(byte);
    }
    putchar(']');
}

#endif
