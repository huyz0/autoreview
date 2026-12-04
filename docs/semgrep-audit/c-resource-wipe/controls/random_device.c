#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/random.h>
#include <unistd.h>

int unchecked_random_read(unsigned char *out, size_t size) {
    // audit: clean c-random-device-handle-leak closed-after-read
    // audit: origin ignored-byte-count
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    // audit: positive c-unchecked-random-device-read ignored-byte-count
    read(fd, out, size);
    return close(fd);
}

int checked_read_without_close(unsigned char *out, size_t size) {
    // audit: positive c-random-device-handle-leak missing-close
    int fd = open("/dev/random", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    // audit: clean c-unchecked-random-device-read validated-byte-count
    ssize_t n = read(fd, out, size);
    return n >= 0 && (size_t)n == size ? 0 : -1;
}

int branch_leaves_handle_open(unsigned char *out, size_t size) {
    // audit: positive c-random-device-handle-leak returns-before-close
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, out, size);
    if (n < 0 || (size_t)n != size) {
        return -1;
    }
    return close(fd);
}

int checked_and_closed(unsigned char *out, size_t size) {
    // audit: clean c-random-device-handle-leak cleanup-on-all-owned-paths
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    // audit: clean c-unchecked-random-device-read cleanup-then-validate
    ssize_t n = read(fd, out, size);
    int close_status = close(fd);
    return n >= 0 && (size_t)n == size && close_status == 0 ? 0 : -1;
}

int open_for_caller(void) {
    // audit: clean c-random-device-handle-leak returned-ownership
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    return fd;
}

int checked_linux_random(unsigned char *out, size_t size) {
    // audit: clean c-unchecked-random-device-read fd-less-random
    ssize_t n = getrandom(out, size, 0);
    return n >= 0 && (size_t)n == size ? 0 : -1;
}

int read_status_file(unsigned char *out, size_t size) {
    int fd = open("/var/run/example/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    // audit: clean c-unchecked-random-device-read ordinary-read
    ssize_t n = read(fd, out, size);
    int close_status = close(fd);
    return n >= 0 && (size_t)n == size && close_status == 0 ? 0 : -1;
}

int checked_stdio_random(unsigned char *out, size_t size) {
    // audit: clean c-random-device-handle-leak stdio-fclose
    FILE *random = fopen("/dev/urandom", "rb");
    if (random == NULL) {
        return -1;
    }
    size_t n = fread(out, 1, size, random);
    int close_status = fclose(random);
    return n == size && close_status == 0 ? 0 : -1;
}

int stdio_random_without_fclose(unsigned char *out, size_t size) {
    // audit: positive c-random-device-handle-leak stdio-missing-fclose
    FILE *random = fopen("/dev/urandom", "rb");
    if (random == NULL) {
        return -1;
    }
    size_t n = fread(out, 1, size, random);
    return n == size ? 0 : -1;
}

int random_shared_cleanup(unsigned char *out, size_t size) {
    // audit: clean c-random-device-handle-leak forward-cleanup-label
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    int status = -1;
    ssize_t n = read(fd, out, size);
    if (n < 0 || (size_t)n != size) {
        goto cleanup;
    }
    status = 0;
cleanup:
    return close(fd) == 0 ? status : -1;
}
