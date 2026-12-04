#define _DEFAULT_SOURCE 1
#define __STDC_WANT_LIB_EXT1__ 1
#include <stdlib.h>
#include <string.h>

#if defined(HAVE_OPENSSL)
#include <openssl/crypto.h>
#include <openssl/evp.h>
#endif

enum { AUTH_SECRET_SIZE = 32 };

/* Fixture contract: these adapters fill or read bytes without keeping the pointer. */
extern int load_auth_secret(unsigned char *out, size_t capacity);
extern int verify_auth_secret(const unsigned char *secret, size_t length);

int terminal_stack_wipe(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    if (load_auth_secret(authentication_secret, sizeof(authentication_secret)) != 0) {
        explicit_bzero(authentication_secret, sizeof(authentication_secret));
        return -1;
    }
    int result = verify_auth_secret(authentication_secret, sizeof(authentication_secret));
    // audit: positive c-sensitive-buffer-insecure-erasure terminal-stack-wipe
    memset(authentication_secret, 0, sizeof(authentication_secret));
    return result;
}

int terminal_heap_wipe(void) {
    unsigned char *authentication_secret = malloc(AUTH_SECRET_SIZE);
    if (authentication_secret == NULL) {
        return -1;
    }
    int result = load_auth_secret(authentication_secret, AUTH_SECRET_SIZE);
    // audit: positive c-sensitive-buffer-insecure-erasure before-free
    memset(authentication_secret, 0, AUTH_SECRET_SIZE);
    free(authentication_secret);
    return result;
}

int secure_stack_wipe(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    int result = load_auth_secret(authentication_secret, sizeof(authentication_secret));
    // audit: clean c-sensitive-buffer-insecure-erasure explicit-bzero
    explicit_bzero(authentication_secret, sizeof(authentication_secret));
    return result;
}

#if defined(HAVE_MEMSET_EXPLICIT)
int secure_c23_wipe(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    int result = load_auth_secret(authentication_secret, sizeof(authentication_secret));
    // audit: clean c-sensitive-buffer-insecure-erasure c23-explicit-api
    memset_explicit(authentication_secret, 0, sizeof(authentication_secret));
    return result;
}
#endif

#if defined(__STDC_LIB_EXT1__)
int secure_annex_k_wipe(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    int result = load_auth_secret(authentication_secret, sizeof(authentication_secret));
    // audit: clean c-sensitive-buffer-insecure-erasure annex-k-explicit-api
    return memset_s(authentication_secret, sizeof(authentication_secret),
                    0, sizeof(authentication_secret)) == 0 ? result : -1;
}
#endif

#if defined(HAVE_OPENSSL)
int secure_openssl_wipe(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    int result = load_auth_secret(authentication_secret, sizeof(authentication_secret));
    // audit: clean c-sensitive-buffer-insecure-erasure openssl-cleanse
    OPENSSL_cleanse(authentication_secret, sizeof(authentication_secret));
    return result;
}
#endif

int initialize_before_loading(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    // audit: clean c-sensitive-buffer-insecure-erasure loading-initialization
    memset(authentication_secret, 0, sizeof(authentication_secret));
    int result = load_auth_secret(authentication_secret, sizeof(authentication_secret));
    explicit_bzero(authentication_secret, sizeof(authentication_secret));
    return result;
}

void clear_for_reuse(unsigned char public_message[static 64]) {
    // audit: clean c-sensitive-buffer-insecure-erasure caller-observable-reset
    memset(public_message, 0, 64);
}

int reset_then_observe(void) {
    unsigned char authentication_secret[AUTH_SECRET_SIZE];
    if (load_auth_secret(authentication_secret, sizeof(authentication_secret)) != 0) {
        explicit_bzero(authentication_secret, sizeof(authentication_secret));
        return -1;
    }
    // audit: clean c-sensitive-buffer-insecure-erasure observed-reset
    memset(authentication_secret, 0, sizeof(authentication_secret));
    return verify_auth_secret(authentication_secret, sizeof(authentication_secret));
}

#if defined(HAVE_OPENSSL)
int openssl_derived_key(const char *password, const unsigned char *salt, int salt_size) {
    unsigned char derived_key[AUTH_SECRET_SIZE];
    if (PKCS5_PBKDF2_HMAC(password, -1, salt, salt_size, 100000,
                          EVP_sha256(), sizeof(derived_key), derived_key) != 1) {
        OPENSSL_cleanse(derived_key, sizeof(derived_key));
        return -1;
    }
    int result = verify_auth_secret(derived_key, sizeof(derived_key));
    // audit: positive c-sensitive-buffer-insecure-erasure modeled-key-derivation
    memset(derived_key, 0, sizeof(derived_key));
    return result;
}
#endif
