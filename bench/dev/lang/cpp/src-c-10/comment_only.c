/* Historical note: old builds called EVP_rc4() and SHA1(). */
const char *disabled_ciphers = "!aNULL:!eNULL:!MD5:!DES:!RC4";
int helper_noop(void) { return 0; }
