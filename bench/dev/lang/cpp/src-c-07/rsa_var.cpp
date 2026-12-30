#include <openssl/rsa.h>

RSA *make_key(int configured_bits, BIGNUM *e) {
    RSA *r = RSA_new();
    RSA_generate_key_ex(r, configured_bits, e, NULL);
    return r;
}
