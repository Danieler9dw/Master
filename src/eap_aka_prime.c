#include "eap_aka_prime.h"

#include "crypto.h"
#include "eap.h"
#include "eap_attr.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

#define EAP_AKA_PRIME_TYPE 50
#define EAP_AKA_PRIME_SUBTYPE_CHALLENGE 1
#define AT_RAND 1
#define AT_AUTN 2
#define AT_RES 3
#define AT_MAC 11
#define AT_KDF_INPUT 23
#define AT_KDF 24
#define EAP_AKA_PRIME_TYPE_DATA_HEADER 3
#define EAP_AKA_PRIME_MAX_NETWORK_NAME 1016

typedef struct {
    const uint8_t *data;
    size_t len;
} byte_span_t;

static int hmac_sha256v(const uint8_t *key, size_t key_len,
                        const byte_span_t *parts, size_t part_count,
                        uint8_t out[32])
{
    size_t total = 0;
    for (size_t i = 0; i < part_count; i++) {
        if ((!parts[i].data && parts[i].len != 0) ||
            parts[i].len > SIZE_MAX - total) {
            return -1;
        }
        total += parts[i].len;
    }
    if (total > INT_MAX) {
        return -1;
    }

    uint8_t *input = total == 0 ? NULL : malloc(total);
    if (total != 0 && !input) {
        return -1;
    }
    size_t offset = 0;
    for (size_t i = 0; i < part_count; i++) {
        if (parts[i].len != 0) {
            memcpy(input + offset, parts[i].data, parts[i].len);
            offset += parts[i].len;
        }
    }
    int rc = tac_hmac_sha256(key, key_len, input, total, out);
    if (input) {
        OPENSSL_cleanse(input, total);
        free(input);
    }
    return rc;
}

int eap_aka_prime_derive_ck_ik(const uint8_t ck[16], const uint8_t ik[16],
                               const uint8_t *network_name,
                               size_t network_name_len,
                               const uint8_t sqn_xor_ak[6],
                               uint8_t ck_prime[16], uint8_t ik_prime[16])
{
    if (ck_prime) {
        OPENSSL_cleanse(ck_prime, 16);
    }
    if (ik_prime) {
        OPENSSL_cleanse(ik_prime, 16);
    }
    if (!ck || !ik || (!network_name && network_name_len != 0) ||
        network_name_len == 0 || network_name_len > UINT16_MAX ||
        !sqn_xor_ak || !ck_prime || !ik_prime) {
        return -1;
    }

    uint8_t key[32];
    uint8_t result[32];
    uint8_t function_code = 0x20;
    uint8_t network_name_len_be[2] = {
        (uint8_t)(network_name_len >> 8), (uint8_t)network_name_len
    };
    const uint8_t sqn_xor_ak_len_be[2] = {0, 6};
    memcpy(key, ck, 16);
    memcpy(key + 16, ik, 16);

    byte_span_t input[] = {
        {&function_code, 1},
        {network_name, network_name_len},
        {network_name_len_be, sizeof(network_name_len_be)},
        {sqn_xor_ak, 6},
        {sqn_xor_ak_len_be, sizeof(sqn_xor_ak_len_be)}
    };
    int rc = hmac_sha256v(key, sizeof(key), input,
                          sizeof(input) / sizeof(input[0]), result);
    if (rc == 0) {
        memcpy(ck_prime, result, 16);
        memcpy(ik_prime, result + 16, 16);
    }
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(result, sizeof(result));
    return rc;
}

int eap_aka_prime_derive_keys(const uint8_t ck_prime[16],
                              const uint8_t ik_prime[16],
                              const uint8_t *identity, size_t identity_len,
                              eap_aka_prime_keys_t *keys)
{
    if (keys) {
        OPENSSL_cleanse(keys, sizeof(*keys));
    }
    if (!ck_prime || !ik_prime || (!identity && identity_len != 0) || !keys ||
        identity_len > SIZE_MAX - 8) {
        return -1;
    }

    uint8_t key[32];
    uint8_t previous[32];
    uint8_t output[EAP_AKA_PRIME_KEYS_LEN];
    const uint8_t label[] = "EAP-AKA'";
    memcpy(key, ik_prime, 16);
    memcpy(key + 16, ck_prime, 16);

    size_t output_offset = 0;
    size_t previous_len = 0;
    uint8_t counter = 1;
    int rc = 0;
    while (output_offset < sizeof(output)) {
        byte_span_t input[] = {
            {previous, previous_len},
            {label, sizeof(label) - 1},
            {identity, identity_len},
            {&counter, 1}
        };
        rc = hmac_sha256v(key, sizeof(key), input,
                          sizeof(input) / sizeof(input[0]), previous);
        if (rc != 0) {
            break;
        }
        previous_len = sizeof(previous);
        size_t remaining = sizeof(output) - output_offset;
        size_t copy_len = remaining < sizeof(previous) ? remaining : sizeof(previous);
        memcpy(output + output_offset, previous, copy_len);
        output_offset += copy_len;
        if (output_offset < sizeof(output) && counter == UINT8_MAX) {
            rc = -1;
            break;
        }
        counter++;
    }

    if (rc == 0) {
        size_t offset = 0;
        memcpy(keys->k_encr, output + offset, sizeof(keys->k_encr));
        offset += sizeof(keys->k_encr);
        memcpy(keys->k_aut, output + offset, sizeof(keys->k_aut));
        offset += sizeof(keys->k_aut);
        memcpy(keys->k_re, output + offset, sizeof(keys->k_re));
        offset += sizeof(keys->k_re);
        memcpy(keys->msk, output + offset, sizeof(keys->msk));
        offset += sizeof(keys->msk);
        memcpy(keys->emsk, output + offset, sizeof(keys->emsk));
    } else {
        OPENSSL_cleanse(keys, sizeof(*keys));
    }
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(previous, sizeof(previous));
    OPENSSL_cleanse(output, sizeof(output));
    return rc;
}

int eap_aka_prime_compute_mac(const uint8_t k_aut[32], const uint8_t *packet,
                              size_t packet_len, size_t mac_offset,
                              uint8_t mac[16])
{
    if (!k_aut || !packet || !mac || mac_offset > packet_len ||
        packet_len - mac_offset < EAP_AKA_PRIME_MAC_LEN) {
        return -1;
    }

    uint8_t *copy = malloc(packet_len);
    if (!copy) {
        return -1;
    }
    memcpy(copy, packet, packet_len);
    memset(copy + mac_offset, 0, EAP_AKA_PRIME_MAC_LEN);

    uint8_t full_mac[32];
    int rc = tac_hmac_sha256(k_aut, EAP_AKA_PRIME_K_AUT_LEN,
                             copy, packet_len, full_mac);
    if (rc == 0) {
        memcpy(mac, full_mac, EAP_AKA_PRIME_MAC_LEN);
    }
    OPENSSL_cleanse(full_mac, sizeof(full_mac));
    OPENSSL_cleanse(copy, packet_len);
    free(copy);
    return rc;
}

int eap_aka_prime_verify_mac(const uint8_t k_aut[32], const uint8_t *packet,
                             size_t packet_len, size_t mac_offset,
                             const uint8_t expected[16])
{
    if (!expected) {
        return -1;
    }
    uint8_t actual[16];
    int rc = eap_aka_prime_compute_mac(k_aut, packet, packet_len, mac_offset,
                                       actual);
    if (rc == 0 && !tac_constant_time_equal(actual, expected, sizeof(actual))) {
        rc = -1;
    }
    OPENSSL_cleanse(actual, sizeof(actual));
    return rc;
}

void eap_aka_prime_session_clear(eap_aka_prime_session_t *session)
{
    if (session) {
        OPENSSL_cleanse(session, sizeof(*session));
    }
}

int eap_aka_prime_start(eap_aka_prime_session_t *session, uint8_t identifier,
                        const uint8_t *identity, size_t identity_len,
                        const uint8_t *network_name, size_t network_name_len,
                        eap_aka_prime_backend_fn backend, void *backend_context,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (out_len) {
        *out_len = 0;
    }
    if (!session || !identity || identity_len == 0 || !network_name ||
        network_name_len == 0 || network_name_len > EAP_AKA_PRIME_MAX_NETWORK_NAME ||
        !backend || !out || !out_len) {
        return -1;
    }
    eap_aka_prime_session_clear(session);

    uint8_t rand[16], autn[16], res[16], ck[16], ik[16];
    uint8_t ck_prime[16], ik_prime[16];
    eap_aka_prime_keys_t keys;
    uint8_t type_data[2048] = {0};
    size_t res_len = 0;
    if (backend(backend_context, identity, identity_len, rand, autn, res,
                &res_len, ck, ik) != 0 ||
        res_len < 4 || res_len > sizeof(res)) {
        goto fail;
    }

    if (eap_aka_prime_derive_ck_ik(ck, ik, network_name, network_name_len,
                                   autn, ck_prime, ik_prime) != 0 ||
        eap_aka_prime_derive_keys(ck_prime, ik_prime, identity, identity_len,
                                  &keys) != 0) {
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }

    size_t attr_offset = EAP_AKA_PRIME_TYPE_DATA_HEADER;
    uint8_t rand_value[18] = {0};
    uint8_t autn_value[18] = {0};
    memcpy(rand_value + 2, rand, sizeof(rand));
    memcpy(autn_value + 2, autn, sizeof(autn));
    if (eap_attr_append(type_data, sizeof(type_data), &attr_offset,
                        AT_RAND, rand_value, sizeof(rand_value)) != 0 ||
        eap_attr_append(type_data, sizeof(type_data), &attr_offset,
                        AT_AUTN, autn_value, sizeof(autn_value)) != 0) {
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }

    uint8_t kdf_value[2] = {0, 1};
    if (eap_attr_append(type_data, sizeof(type_data), &attr_offset,
                        AT_KDF, kdf_value, sizeof(kdf_value)) != 0) {
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }

    size_t kdf_input_len = network_name_len + 2;
    uint8_t *kdf_input = malloc(kdf_input_len);
    if (!kdf_input) {
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }
    kdf_input[0] = (uint8_t)(network_name_len >> 8);
    kdf_input[1] = (uint8_t)network_name_len;
    memcpy(kdf_input + 2, network_name, network_name_len);
    int attr_rc = eap_attr_append(type_data, sizeof(type_data), &attr_offset,
                                  AT_KDF_INPUT, kdf_input, kdf_input_len);
    OPENSSL_cleanse(kdf_input, kdf_input_len);
    free(kdf_input);
    if (attr_rc != 0) {
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }

    size_t mac_attr_offset = attr_offset;
    uint8_t mac_value[18] = {0};
    if (eap_attr_append(type_data, sizeof(type_data), &attr_offset,
                        AT_MAC, mac_value, sizeof(mac_value)) != 0) {
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }
    type_data[0] = EAP_AKA_PRIME_SUBTYPE_CHALLENGE;

    size_t encoded = eap_encode_request(identifier, EAP_AKA_PRIME_TYPE,
                                        type_data, attr_offset, out, out_cap);
    size_t mac_offset = 9 + mac_attr_offset;
    if (encoded == 0 ||
        eap_aka_prime_compute_mac(keys.k_aut, out, encoded, mac_offset,
                                  out + mac_offset) != 0) {
        if (encoded != 0) {
            OPENSSL_cleanse(out, encoded);
        }
        OPENSSL_cleanse(&keys, sizeof(keys));
        goto fail;
    }

    session->identifier = identifier;
    memcpy(session->expected_res, res, res_len);
    session->expected_res_len = res_len;
    memcpy(&session->keys, &keys, sizeof(keys));
    session->active = 1;
    *out_len = encoded;
    OPENSSL_cleanse(&keys, sizeof(keys));
    OPENSSL_cleanse(rand, sizeof(rand));
    OPENSSL_cleanse(autn, sizeof(autn));
    OPENSSL_cleanse(res, sizeof(res));
    OPENSSL_cleanse(ck, sizeof(ck));
    OPENSSL_cleanse(ik, sizeof(ik));
    OPENSSL_cleanse(ck_prime, sizeof(ck_prime));
    OPENSSL_cleanse(ik_prime, sizeof(ik_prime));
    OPENSSL_cleanse(type_data, sizeof(type_data));
    return 0;

fail:
    OPENSSL_cleanse(&keys, sizeof(keys));
    OPENSSL_cleanse(type_data, sizeof(type_data));
    OPENSSL_cleanse(rand, sizeof(rand));
    OPENSSL_cleanse(autn, sizeof(autn));
    OPENSSL_cleanse(res, sizeof(res));
    OPENSSL_cleanse(ck, sizeof(ck));
    OPENSSL_cleanse(ik, sizeof(ik));
    OPENSSL_cleanse(ck_prime, sizeof(ck_prime));
    OPENSSL_cleanse(ik_prime, sizeof(ik_prime));
    eap_aka_prime_session_clear(session);
    return -1;
}

int eap_aka_prime_process_response(eap_aka_prime_session_t *session,
                                   const uint8_t *packet, size_t packet_len,
                                   eap_aka_prime_keys_t *keys_out)
{
    if (keys_out) {
        OPENSSL_cleanse(keys_out, sizeof(*keys_out));
    }
    if (!session || !session->active || !packet) {
        return -1;
    }

    eap_header_t header;
    const uint8_t *type_data;
    size_t type_data_len;
    if (eap_decode(packet, packet_len, &header, &type_data, &type_data_len) != 0 ||
        header.code != EAP_CODE_RESPONSE || header.type != EAP_AKA_PRIME_TYPE ||
        header.identifier != session->identifier ||
        type_data_len < EAP_AKA_PRIME_TYPE_DATA_HEADER ||
        type_data[0] != EAP_AKA_PRIME_SUBTYPE_CHALLENGE ||
        type_data[1] != 0 || type_data[2] != 0) {
        goto fail;
    }

    const uint8_t *mac = NULL;
    size_t mac_offset = 0;
    eap_attr_iter_t iter;
    eap_attr_t attr;
    eap_attr_iter_init(&iter, type_data + EAP_AKA_PRIME_TYPE_DATA_HEADER,
                       type_data_len - EAP_AKA_PRIME_TYPE_DATA_HEADER);
    for (;;) {
        size_t attr_start = iter.offset;
        int rc = eap_attr_iter_next(&iter, &attr);
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            goto fail;
        }
        if (attr.type == AT_MAC) {
            if (mac || attr.value_len != 18) {
                goto fail;
            }
            mac = attr.value + 2;
            mac_offset = 12 + attr_start;
        }
    }
    if (!mac || eap_aka_prime_verify_mac(session->keys.k_aut, packet,
                                         packet_len, mac_offset, mac) != 0) {
        goto fail;
    }

    int found_res = 0;
    const uint8_t *response_res = NULL;
    size_t response_res_len = 0;
    eap_attr_iter_init(&iter, type_data + EAP_AKA_PRIME_TYPE_DATA_HEADER,
                       type_data_len - EAP_AKA_PRIME_TYPE_DATA_HEADER);
    for (;;) {
        int rc = eap_attr_iter_next(&iter, &attr);
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            goto fail;
        }
        if (attr.type == AT_RES) {
            if (found_res || attr.value_len < 6) {
                goto fail;
            }
            size_t res_bits = ((size_t)attr.value[0] << 8) | attr.value[1];
            if (res_bits < 32 || res_bits > 128 || (res_bits & 7) != 0) {
                goto fail;
            }
            response_res_len = res_bits / 8;
            size_t raw_len = 2 + response_res_len;
            size_t padded_total = (raw_len + 2 + 3) & ~(size_t)3;
            size_t padded_value_len = padded_total - 2;
            if (attr.value_len != padded_value_len) {
                goto fail;
            }
            for (size_t i = raw_len; i < padded_value_len; i++) {
                if (attr.value[i] != 0) {
                    goto fail;
                }
            }
            response_res = attr.value + 2;
            found_res = 1;
        } else if (attr.type != AT_MAC && !eap_attr_is_skippable(attr.type)) {
            goto fail;
        }
    }
    if (!found_res || response_res_len != session->expected_res_len ||
        !tac_constant_time_equal(response_res, session->expected_res,
                                 response_res_len)) {
        goto fail;
    }

    if (keys_out) {
        memcpy(keys_out, &session->keys, sizeof(*keys_out));
    }
    eap_aka_prime_session_clear(session);
    return 0;

fail:
    eap_aka_prime_session_clear(session);
    return -1;
}
