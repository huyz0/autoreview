#include <stdlib.h>

static void inspect_pointer(const void *value) {
    (void)value;
}

#define free inspect_pointer

void no_standard_release(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    // audit: nonapplicable c-local-pointer-double-free macro-homonym
    free(record);
}
