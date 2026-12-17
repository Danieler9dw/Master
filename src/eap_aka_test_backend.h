#ifndef TAC_EAP_AKA_TEST_BACKEND_H
#define TAC_EAP_AKA_TEST_BACKEND_H

#include "eap_aka_prime.h"

int eap_aka_test_backend(void *context, const uint8_t *identity,
                         size_t identity_len, uint8_t rand[16],
                         uint8_t autn[16], uint8_t res[16], size_t *res_len,
                         uint8_t ck[16], uint8_t ik[16]);

#endif
