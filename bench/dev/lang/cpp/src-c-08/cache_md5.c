#include <openssl/md5.h>
#include <stddef.h>

void etag_md5(const unsigned char *buf, size_t len, unsigned char out[MD5_DIGEST_LENGTH]) {
    MD5(buf, len, out);
}
