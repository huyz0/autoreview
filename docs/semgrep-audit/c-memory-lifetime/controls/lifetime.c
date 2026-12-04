#include <stdlib.h>

struct sample {
    int value;
};

extern int consume(int value);
extern int consume_two(int context, int value);
extern int opaque_pointer(const int *value);

void adjacent_release(void) {
    int *record = malloc(sizeof(*record));
    free(record); /* audit: origin adjacent-release */
    // audit: native c-local-pointer-double-free adjacent-release
    free(record);
}

int adjacent_member(void) {
    struct sample *record = calloc(1, sizeof(*record));
    free(record); /* audit: origin adjacent-member */
    // audit: native c-local-pointer-use-after-free adjacent-member
    return record->value;
}

int adjacent_single_argument(void) {
    int *record = calloc(1, sizeof(*record));
    free(record); /* audit: origin adjacent-single-argument */
    // audit: native c-local-pointer-use-after-free adjacent-single-argument
    return consume(*record);
}

int harmless_statement_between_releases(void) {
    int *record = malloc(sizeof(*record));
    free(record); /* audit: origin separated-releases */
    const int status = 0;
    // audit: gap c-local-pointer-double-free separated-releases
    free(record);
    return status;
}

int guarded_allocation(void) {
    int *record = calloc(1, sizeof(*record));
    if (record == NULL) {
        return -1;
    }
    free(record); /* audit: origin guarded-allocation */
    // audit: gap c-local-pointer-use-after-free guarded-allocation
    return record[0];
}

int nonfirst_argument(void) {
    int *record = calloc(1, sizeof(*record));
    free(record); /* audit: origin nonfirst-argument */
    // audit: gap c-local-pointer-use-after-free nonfirst-argument
    return consume_two(0, *record);
}

int may_release_on_branch(int condition) {
    int *record = calloc(1, sizeof(*record));
    if (record == NULL) {
        return -1;
    }
    if (condition) {
        free(record); /* audit: origin reachable-release-branch */
    }
    // audit: gap c-local-pointer-use-after-free reachable-release-branch
    int result = record[0];
    if (!condition) {
        free(record);
    }
    return result;
}

void fresh_allocation(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    record = malloc(sizeof(*record));
    // audit: clean c-local-pointer-double-free fresh-allocation
    free(record);
}

void null_reset(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    record = NULL;
    // audit: clean c-local-pointer-double-free null-reset
    free(record);
}

int read_before_release(int should_return_early) {
    int *record = calloc(1, sizeof(*record));
    if (record == NULL) {
        return -1;
    }
    if (should_return_early) {
        free(record);
        return 0;
    }
    // audit: clean c-local-pointer-use-after-free releasing-branch-exits
    int result = consume(*record);
    free(record);
    return result;
}

size_t scalar_sizeof(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    // audit: nonapplicable c-local-pointer-use-after-free unevaluated-scalar-sizeof
    return sizeof(record[0]);
}

int type_selection(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    // audit: nonapplicable c-local-pointer-use-after-free unevaluated-generic-control
    return _Generic(*record, int: 1, default: 0);
}

int opaque_callee(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    // audit: unresolved c-local-pointer-use-after-free bare-pointer-unknown-callee
    return opaque_pointer(record);
}

extern int audit_count(void);

int unordered_argument_effects(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    // audit: unresolved c-local-pointer-use-after-free opaque-sibling-argument
    return consume_two(audit_count(), *record);
}

int unevaluated_argument(void) {
    int *record = malloc(sizeof(*record));
    free(record);
    // audit: nonapplicable c-local-pointer-use-after-free unevaluated-multiple-arguments
    return consume_two(sizeof(*record), 0);
}

void release_after_allocation_check(void) {
    int *record = malloc(sizeof(*record));
    if (!record)
        return;
    free(record); /* audit: origin null-guard-release */
    // audit: gap c-local-pointer-double-free null-guard-release
    free(record);
}

int allocation_replaced_on_failure(void) {
    int *record = malloc(sizeof(*record));
    if (record == NULL) {
        record = calloc(1, sizeof(*record));
    }
    free(record);
    // audit: unresolved c-local-pointer-use-after-free conditional-replacement
    return *record;
}
