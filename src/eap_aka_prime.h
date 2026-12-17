#ifndef TAC_EAP_AKA_PRIME_H
#define TAC_EAP_AKA_PRIME_H

#include <stddef.h>
#include <stdint.h>

#define EAP_AKA_PRIME_CK_LEN 16
#define EAP_AKA_PRIME_IK_LEN 16
#define EAP_AKA_PRIME_K_ENCR_LEN 16
#define EAP_AKA_PRIME_K_AUT_LEN 32
#define EAP_AKA_PRIME_K_RE_LEN 32
#define EAP_AKA_PRIME_MSK_LEN 64
#define EAP_AKA_PRIME_EMSK_LEN 64
#define EAP_AKA_PRIME_KEYS_LEN 208
#define EAP_AKA_PRIME_MAC_LEN 16

typedef struct {
    uint8_t k_encr[EAP_AKA_PRIME_K_ENCR_LEN];
    uint8_t k_aut[EAP_AKA_PRIME_K_AUT_LEN];
    uint8_t k_re[EAP_AKA_PRIME_K_RE_LEN];
    uint8_t msk[EAP_AKA_PRIME_MSK_LEN];
    uint8_t emsk[EAP_AKA_PRIME_EMSK_LEN];
} eap_aka_prime_keys_t;

/* The backend must authenticate the subscriber and generate an AKA'
 * challenge with the AMF separation bit set. */
typedef int (*eap_aka_prime_backend_fn)(
    void *context, const uint8_t *identity, size_t identity_len,
    uint8_t rand[16], uint8_t autn[16], uint8_t res[16], size_t *res_len,
    uint8_t ck[16], uint8_t ik[16]);

typedef struct {
    uint8_t identifier;
    uint8_t expected_res[16];
    size_t expected_res_len;
    eap_aka_prime_keys_t keys;
    int active;
} eap_aka_prime_session_t;

int eap_aka_prime_derive_ck_ik(const uint8_t ck[EAP_AKA_PRIME_CK_LEN],
                               const uint8_t ik[EAP_AKA_PRIME_IK_LEN],
                               const uint8_t *network_name,
                               size_t network_name_len,
                               const uint8_t sqn_xor_ak[6],
                               uint8_t ck_prime[EAP_AKA_PRIME_CK_LEN],
                               uint8_t ik_prime[EAP_AKA_PRIME_IK_LEN]);

int eap_aka_prime_derive_keys(const uint8_t ck_prime[EAP_AKA_PRIME_CK_LEN],
                              const uint8_t ik_prime[EAP_AKA_PRIME_IK_LEN],
                              const uint8_t *identity, size_t identity_len,
                              eap_aka_prime_keys_t *keys);

int eap_aka_prime_compute_mac(const uint8_t k_aut[EAP_AKA_PRIME_K_AUT_LEN],
                              const uint8_t *packet, size_t packet_len,
                              size_t mac_offset,
                              uint8_t mac[EAP_AKA_PRIME_MAC_LEN]);
int eap_aka_prime_verify_mac(const uint8_t k_aut[EAP_AKA_PRIME_K_AUT_LEN],
                             const uint8_t *packet, size_t packet_len,
                             size_t mac_offset,
                             const uint8_t expected[EAP_AKA_PRIME_MAC_LEN]);

void eap_aka_prime_session_clear(eap_aka_prime_session_t *session);
int eap_aka_prime_start(eap_aka_prime_session_t *session, uint8_t identifier,
                        const uint8_t *identity, size_t identity_len,
                        const uint8_t *network_name, size_t network_name_len,
                        eap_aka_prime_backend_fn backend, void *backend_context,
                        uint8_t *out, size_t out_cap, size_t *out_len);
int eap_aka_prime_process_response(eap_aka_prime_session_t *session,
                                   const uint8_t *packet, size_t packet_len,
                                   eap_aka_prime_keys_t *keys_out);

#endif
