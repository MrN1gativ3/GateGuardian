#define _GNU_SOURCE
#include "rule_files.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/file.h>
#include <unistd.h>

static int secure_file(const char *path, int *fd, size_t expected_size)
{
    struct stat status;
    ssize_t size;
    *fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (*fd < 0)
        return -errno;
    if (fstat(*fd, &status) || !S_ISREG(status.st_mode) ||
        status.st_uid != geteuid() || (status.st_mode & 0022) ||
        status.st_nlink != 1 ||
        (expected_size && status.st_size != (off_t)expected_size)) {
        close(*fd);
        *fd = -1;
        return -EPERM;
    }
    size = status.st_size;
    return size < 0 || size > INT_MAX ? -EINVAL : (int)size;
}

static int read_exact(int fd, void *buffer, size_t size)
{
    size_t done = 0;
    while (done < size) {
        ssize_t result = pread(fd, (char *)buffer + done, size - done,
                               (off_t)done);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0)
            return -EIO;
        done += (size_t)result;
    }
    return 0;
}

int gg_rule_key_load(const char *path, uint8_t key[GG_PUBLIC_KEY_SIZE])
{
    int fd, result;
    if (!path || !key)
        return -EINVAL;
    result = secure_file(path, &fd, GG_PUBLIC_KEY_SIZE);
    if (result < 0)
        return result;
    result = read_exact(fd, key, GG_PUBLIC_KEY_SIZE);
    close(fd);
    return result;
}

int gg_rule_revision_load(const char *path, uint64_t *revision)
{
    char text[32];
    char *end;
    unsigned long long value;
    int fd, size, result;
    if (!path || !revision)
        return -EINVAL;
    *revision = 0;
    size = secure_file(path, &fd, 0);
    if (size == -ENOENT)
        return 0;
    if (size < 1 || size >= (int)sizeof(text))
        return size < 0 ? size : -EINVAL;
    result = read_exact(fd, text, (size_t)size);
    close(fd);
    if (result)
        return result;
    text[size] = 0;
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno || end == text || (*end && !(*end == '\n' && !end[1])))
        return -EINVAL;
    *revision = (uint64_t)value;
    return 0;
}

int gg_rule_revision_commit(const char *path, uint64_t revision)
{
    char *copy, *slash, *directory, *name;
    char temporary[96], lock_name[96], text[32];
    uint64_t current;
    struct stat status;
    int directory_fd = -1, lock_fd = -1, fd = -1, result, length;
    if (!path || !*path)
        return -EINVAL;
    copy = strdup(path);
    if (!copy)
        return -ENOMEM;
    slash = strrchr(copy, '/');
    if (slash) {
        *slash = 0;
        directory = *copy ? copy : "/";
        name = slash + 1;
    } else {
        directory = ".";
        name = copy;
    }
    if (!*name) {
        result = -EINVAL;
        goto done;
    }
    if (snprintf(lock_name, sizeof(lock_name), ".%s.lock", name) >=
        (int)sizeof(lock_name)) {
        result = -ENAMETOOLONG;
        goto done;
    }
    directory_fd = open(directory, O_RDONLY | O_CLOEXEC | O_DIRECTORY |
                        O_NOFOLLOW);
    if (directory_fd < 0 || fstat(directory_fd, &status) ||
        !S_ISDIR(status.st_mode) || status.st_uid != geteuid() ||
        (status.st_mode & 0022)) {
        result = directory_fd < 0 ? -errno : -EPERM;
        goto done;
    }
    lock_fd = openat(directory_fd, lock_name,
                     O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock_fd < 0 || fstat(lock_fd, &status) || !S_ISREG(status.st_mode) ||
        status.st_uid != geteuid() || (status.st_mode & 0077) ||
        status.st_nlink != 1 || flock(lock_fd, LOCK_EX)) {
        result = lock_fd < 0 ? -errno : -EPERM;
        goto done;
    }
    /* Re-read while holding the fixed lock. Concurrent activations can no
     * longer publish a lower revision after a higher one. */
    result = gg_rule_revision_load(path, &current);
    if (result || revision < current) {
        result = result ? result : -ERANGE;
        goto done;
    }
    if (revision == current) {
        result = 0;
        goto done;
    }
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        if (snprintf(temporary, sizeof(temporary), ".%s.tmp.%ld.%u", name,
                     (long)getpid(), attempt) >= (int)sizeof(temporary)) {
            result = -ENAMETOOLONG;
            goto done;
        }
        fd = openat(directory_fd, temporary,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
        if (fd >= 0 || errno != EEXIST)
            break;
    }
    if (fd < 0) {
        result = errno == EEXIST ? -EEXIST : -errno;
        goto done;
    }
    length = snprintf(text, sizeof(text), "%llu\n",
                      (unsigned long long)revision);
    if (length <= 0 || write(fd, text, (size_t)length) != length || fsync(fd) ||
        close(fd)) {
        result = -EIO;
        fd = -1;
        unlinkat(directory_fd, temporary, 0);
        goto done;
    }
    fd = -1;
    if (renameat(directory_fd, temporary, directory_fd, name) ||
        fsync(directory_fd)) {
        result = -errno;
        unlinkat(directory_fd, temporary, 0);
        goto done;
    }
    result = 0;
done:
    if (fd >= 0) {
        close(fd);
        if (directory_fd >= 0)
            unlinkat(directory_fd, temporary, 0);
    }
    if (directory_fd >= 0)
        close(directory_fd);
    if (lock_fd >= 0)
        close(lock_fd);
    free(copy);
    return result;
}
