#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

int main(int argc, char **process_args) { // source: format
    char rendered[64];
    if (argc < 2) return 0;
    printf(process_args[1]); // finding: format
    snprintf(rendered, sizeof rendered, process_args[1]); // finding: format
    printf("%s", process_args[1]);
    return 0;
}

void temporary_key(const char *password, const unsigned char *salt,
                   const unsigned char *iv, EVP_CIPHER_CTX *ctx) {
    unsigned char key[32];
    PKCS5_PBKDF2_HMAC(password, -1, salt, 16, 200000, EVP_sha256(), sizeof key, key); // source: wipe
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), 0, key, iv);
    memset(key, 0, sizeof key); // finding: wipe
}

void explicit_clear(const char *password, const unsigned char *salt) {
    unsigned char key[32];
    PKCS5_PBKDF2_HMAC(password, -1, salt, 16, 200000, EVP_sha256(), sizeof key, key);
    OPENSSL_cleanse(key, sizeof key);
}

int ordinary_initialization(void) {
    char buffer[32];
    memset(buffer, 0, sizeof buffer);
    return buffer[0];
}
