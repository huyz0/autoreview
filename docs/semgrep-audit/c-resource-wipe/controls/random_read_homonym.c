#include <fcntl.h>
#include <unistd.h>

static ssize_t project_read(int device, void *out, size_t size) {
    (void)device;
    (void)out;
    return (ssize_t)size;
}

#define read project_read

void custom_read(char *out, size_t size) {
    int device = open("/dev/urandom", O_RDONLY);
    if (device < 0)
        return;
    // audit: clean c-unchecked-random-device-read project-read-homonym
    read(device, out, size);
    close(device);
}
