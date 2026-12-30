/* DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
 * 20-year IoT device firmware signing & MQTT TLS configuration.
 */
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

int sign_firmware_image(EVP_PKEY *fw_key, const unsigned char *img, size_t len, unsigned char *sig, size_t *siglen) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, fw_key);
    EVP_DigestSign(ctx, sig, siglen, img, len);
    EVP_MD_CTX_free(ctx);
    return 0;
}

void configure_mqtt_tls(SSL_CTX *ssl_ctx) {
    SSL_CTX_set1_groups_list(ssl_ctx, "X25519:P-256");
}
