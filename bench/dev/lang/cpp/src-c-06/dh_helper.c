#include <openssl/dh.h>

DH *init_params(int bits) {
    DH *dh = DH_new();
    DH_generate_parameters_ex(dh, bits, DH_GENERATOR_2, NULL);
    return dh;
}
