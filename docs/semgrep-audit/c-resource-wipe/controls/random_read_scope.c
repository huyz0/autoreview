#include <fcntl.h>
#include <unistd.h>

void assigned_local(char *out, size_t size) {
    int device;
    // audit: origin prior-local-assignment
    device = open("/dev/random", O_RDONLY);
    if (device == -1)
        return;
    // audit: positive c-unchecked-random-device-read prior-local-assignment
    (void)(read(device, out, size));
    close(device);
}

ssize_t forwarded_result(char *out, size_t size) {
    int device = open("/dev/urandom", O_RDONLY);
    if (device < 0)
        return -1;
    // audit: clean c-unchecked-random-device-read forwarded-result
    return read(device, out, size);
}

void already_closed(char *out, size_t size) {
    int device = open("/dev/urandom", O_RDONLY);
    if (device < 0)
        return;
    close(device);
    // audit: clean c-unchecked-random-device-read already-closed
    read(device, out, size);
}

extern void take_device(int fd);

void transferred(char *out, size_t size) {
    int device = open("/dev/urandom", O_RDONLY);
    if (device < 0)
        return;
    take_device(device);
    // audit: clean c-unchecked-random-device-read unknown-ownership-after-transfer
    read(device, out, size);
}

void replaced(char *out, size_t size) {
    int device = open("/dev/urandom", O_RDONLY);
    if (device < 0)
        return;
    close(device);
    device = open("/var/run/example/status", O_RDONLY);
    if (device < 0)
        return;
    // audit: clean c-unchecked-random-device-read replaced-with-ordinary-file
    read(device, out, size);
    close(device);
}

#define RELEASE_DEVICE() close(device)

void macro_release(char *out, size_t size) {
    int device = open("/dev/urandom", O_RDONLY);
    if (device < 0)
        return;
    RELEASE_DEVICE();
    // audit: clean c-unchecked-random-device-read unresolved-macro-may-close-handle
    read(device, out, size);
}

void ordinary_file(char *out, size_t size) {
    int device = open("/tmp/example-status", O_RDONLY);
    if (device < 0)
        return;
    // audit: clean c-unchecked-random-device-read discarded-ordinary-file-read
    read(device, out, size);
    close(device);
}
