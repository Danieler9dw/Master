#include "eap_aka_test_backend.h"

#include <string.h>

int eap_aka_test_backend(void *context, const uint8_t *identity,
                         size_t identity_len, uint8_t rand[16],
                         uint8_t autn[16], uint8_t res[16], size_t *res_len,
                         uint8_t ck[16], uint8_t ik[16])
{
    static const uint8_t test_identity[] = "aka-test@example.invalid";
    (void)context;

    if (!identity || identity_len != sizeof(test_identity) - 1 ||
        memcmp(identity, test_identity, sizeof(test_identity) - 1) != 0 ||
        !rand || !autn || !res || !res_len || !ck || !ik) {
        return -1;
    }

    memset(rand, 0xe0, 16);
    memset(autn, 0xa0, 16);
    memset(res, 0xd0, 8);
    memset(res + 8, 0, 8);
    *res_len = 8;
    memset(ck, 0xc0, 16);
    memset(ik, 0xb0, 16);
    return 0;
}
