#include "eap_aka_prime.h"
#include "eap.h"
#include "eap_attr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_EAP_AKA_PRIME_TYPE 50

static int decode_hex(const char *hex, uint8_t *out, size_t out_len)
{
    if (strlen(hex) != out_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        unsigned value;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) {
            return -1;
        }
        out[i] = (uint8_t)value;
    }
    return 0;
}

static int test_rfc9048_case_one_key_derivation(void)
{
    static const char expected_ck_prime_hex[] =
        "0093962d0dd84aa5684b045c9edffa04";
    static const char expected_ik_prime_hex[] =
        "ccfc230ca74fcc96c0a5d61164f5a76c";
    static const char expected_keys_hex[] =
        "766fa0a6c317174b812d52fbcd11a179"
        "0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea"
        "cf83aa8bc7e0aced892acc98e76a9b2095b558c7795c7094715cb3393aa7d17a"
        "67c42d9aa56c1b79e295e3459fc3d187d42be0bf818d3070e362c5e967a4d544"
        "e8ecfe19358ab3039aff03b7c930588c055babee58a02650b067ec4e9347c75a"
        "f861703cd775590e16c7679ea3874ada866311de290764d760cf76df647ea01c"
        "313f69924bdd7650ca9bac141ea075c4ef9e8029c0e290cdbad5638b63bc23fb";
    const uint8_t ck[16] = {
        0x53,0x49,0xfb,0xe0,0x98,0x64,0x9f,0x94,0x8f,0x5d,0x2e,0x97,0x3a,0x81,0xc0,0x0f
    };
    const uint8_t ik[16] = {
        0x97,0x44,0x87,0x1a,0xd3,0x2b,0xf9,0xbb,0xd1,0xdd,0x5c,0xe5,0x4e,0x3e,0x2e,0x5a
    };
    const uint8_t sqn_xor_ak[6] = {0xbb,0x52,0xe9,0x1c,0x74,0x7a};
    const uint8_t network_name[] = "WLAN";
    const uint8_t identity[] = "0555444333222111";
    uint8_t expected_ck_prime[16];
    uint8_t expected_ik_prime[16];
    uint8_t expected_keys[EAP_AKA_PRIME_KEYS_LEN];
    uint8_t ck_prime[16];
    uint8_t ik_prime[16];
    eap_aka_prime_keys_t keys;

    if (decode_hex(expected_ck_prime_hex, expected_ck_prime, sizeof(expected_ck_prime)) != 0 ||
        decode_hex(expected_ik_prime_hex, expected_ik_prime, sizeof(expected_ik_prime)) != 0 ||
        decode_hex(expected_keys_hex, expected_keys, sizeof(expected_keys)) != 0) {
        fprintf(stderr, "FAIL: invalid RFC 9048 vector\n");
        return -1;
    }

    if (eap_aka_prime_derive_ck_ik(ck, ik, network_name, sizeof(network_name) - 1,
                                   sqn_xor_ak, ck_prime, ik_prime) != 0 ||
        memcmp(ck_prime, expected_ck_prime, sizeof(ck_prime)) != 0 ||
        memcmp(ik_prime, expected_ik_prime, sizeof(ik_prime)) != 0) {
        fprintf(stderr, "FAIL: CK'/IK' derivation differs from RFC 9048 vector\n");
        return -1;
    }
    if (eap_aka_prime_derive_keys(ck_prime, ik_prime, identity,
                                  sizeof(identity) - 1, &keys) != 0 ||
        memcmp(&keys, expected_keys, sizeof(expected_keys)) != 0) {
        fprintf(stderr, "FAIL: session key derivation differs from RFC 9048 vector\n");
        return -1;
    }
    return 0;
}

static int test_mac_verification(void)
{
    const uint8_t key[32] = {1, 2, 3};
    uint8_t packet[28] = {
        2, 7, 0, 28, 50, 1, 0, 0,
        11, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0
    };
    uint8_t mac[16];
    if (eap_aka_prime_compute_mac(key, packet, sizeof(packet), 12, mac) != 0) {
        fprintf(stderr, "FAIL: MAC computation failed\n");
        return -1;
    }
    memcpy(packet + 12, mac, sizeof(mac));
    if (eap_aka_prime_verify_mac(key, packet, sizeof(packet), 12, mac) != 0) {
        fprintf(stderr, "FAIL: valid MAC rejected\n");
        return -1;
    }
    packet[5] ^= 1;
    if (eap_aka_prime_verify_mac(key, packet, sizeof(packet), 12, mac) == 0) {
        fprintf(stderr, "FAIL: modified packet accepted\n");
        return -1;
    }
    return 0;
}

static int test_aka_backend(void *context, const uint8_t *identity,
                            size_t identity_len, uint8_t rand[16],
                            uint8_t autn[16], uint8_t res[16],
                            size_t *res_len, uint8_t ck[16], uint8_t ik[16])
{
    (void)context;
    if (identity_len != 16 || memcmp(identity, "0555444333222111", 16) != 0) {
        return -1;
    }
    static const uint8_t test_rand[16] = {
        0x81,0xe9,0x2b,0x6c,0x0e,0xe0,0xe1,0x2e,0xbc,0xeb,0xa8,0xd9,0x2a,0x99,0xdf,0xa5
    };
    static const uint8_t test_autn[16] = {
        0xbb,0x52,0xe9,0x1c,0x74,0x7a,0xc3,0xab,0x2a,0x5c,0x23,0xd1,0x5e,0xe3,0x51,0xd5
    };
    static const uint8_t test_res[8] = {
        0x28,0xd7,0xb0,0xf2,0xa2,0xec,0x3d,0xe5
    };
    static const uint8_t test_ck[16] = {
        0x53,0x49,0xfb,0xe0,0x98,0x64,0x9f,0x94,0x8f,0x5d,0x2e,0x97,0x3a,0x81,0xc0,0x0f
    };
    static const uint8_t test_ik[16] = {
        0x97,0x44,0x87,0x1a,0xd3,0x2b,0xf9,0xbb,0xd1,0xdd,0x5c,0xe5,0x4e,0x3e,0x2e,0x5a
    };
    memcpy(rand, test_rand, sizeof(test_rand));
    memcpy(autn, test_autn, sizeof(test_autn));
    memcpy(res, test_res, sizeof(test_res));
    memcpy(ck, test_ck, sizeof(test_ck));
    memcpy(ik, test_ik, sizeof(test_ik));
    *res_len = sizeof(test_res);
    return 0;
}

static int make_response(eap_aka_prime_session_t *session, uint8_t identifier,
                         const uint8_t *res, size_t res_len,
                         uint8_t *packet, size_t packet_cap, size_t *packet_len)
{
    uint8_t type_data[128] = {1, 0, 0};
    size_t offset = 3;
    uint8_t res_value[18] = {0};
    res_value[0] = (uint8_t)((res_len * 8) >> 8);
    res_value[1] = (uint8_t)(res_len * 8);
    memcpy(res_value + 2, res, res_len);
    if (eap_attr_append(type_data, sizeof(type_data), &offset, 3,
                        res_value, 2 + res_len) != 0) {
        return -1;
    }
    size_t mac_attr_offset = offset;
    uint8_t mac_value[18] = {0};
    if (eap_attr_append(type_data, sizeof(type_data), &offset, 11,
                        mac_value, sizeof(mac_value)) != 0) {
        return -1;
    }
    *packet_len = eap_encode_response(identifier, TEST_EAP_AKA_PRIME_TYPE,
                                      type_data, offset, packet, packet_cap);
    if (*packet_len == 0) {
        return -1;
    }
    size_t mac_offset = 9 + mac_attr_offset;
    return eap_aka_prime_compute_mac(session->keys.k_aut, packet, *packet_len,
                                     mac_offset, packet + mac_offset);
}

static int test_method_challenge_and_response(void)
{
    static const uint8_t identity[] = "0555444333222111";
    static const uint8_t network_name[] = "WLAN";
    static const uint8_t expected_res[8] = {
        0x28,0xd7,0xb0,0xf2,0xa2,0xec,0x3d,0xe5
    };
    eap_aka_prime_session_t session;
    uint8_t challenge[2048];
    size_t challenge_len = 0;
    if (eap_aka_prime_start(&session, 37, identity, sizeof(identity) - 1,
                            network_name, sizeof(network_name) - 1,
                            test_aka_backend, NULL, challenge, sizeof(challenge),
                            &challenge_len) != 0) {
        fprintf(stderr, "FAIL: method failed to create challenge\n");
        return -1;
    }
    eap_header_t header;
    const uint8_t *type_data;
    size_t type_data_len;
    if (eap_decode(challenge, challenge_len, &header, &type_data,
                   &type_data_len) != 0 ||
        header.code != EAP_CODE_REQUEST || header.identifier != 37 ||
        header.type != TEST_EAP_AKA_PRIME_TYPE || type_data_len < 3 ||
        type_data[0] != 1) {
        fprintf(stderr, "FAIL: malformed AKA' challenge\n");
        return -1;
    }

    uint8_t response[256];
    size_t response_len = 0;
    int response_rc = make_response(&session, 37, expected_res, sizeof(expected_res),
                                    response, sizeof(response), &response_len);
    int process_rc = response_rc == 0 ?
        eap_aka_prime_process_response(&session, response, response_len, NULL) : -2;
    if (response_rc != 0 || process_rc != 0 || session.active) {
        fprintf(stderr, "FAIL: valid AKA' response was rejected\n");
        return -1;
    }

    if (eap_aka_prime_start(&session, 38, identity, sizeof(identity) - 1,
                            network_name, sizeof(network_name) - 1,
                            test_aka_backend, NULL, challenge, sizeof(challenge),
                            &challenge_len) != 0) {
        fprintf(stderr, "FAIL: method failed to create second challenge\n");
        return -1;
    }
    uint8_t invalid_res[8];
    memcpy(invalid_res, expected_res, sizeof(invalid_res));
    invalid_res[0] ^= 1;
    if (make_response(&session, 38, invalid_res, sizeof(invalid_res),
                      response, sizeof(response), &response_len) != 0 ||
        eap_aka_prime_process_response(&session, response, response_len, NULL) == 0 ||
        session.active) {
        fprintf(stderr, "FAIL: incorrect AKA' RES was accepted\n");
        return -1;
    }
    return 0;
}

int main(void)
{
    int failures = 0;
    failures += test_rfc9048_case_one_key_derivation() != 0;
    failures += test_mac_verification() != 0;
    failures += test_method_challenge_and_response() != 0;
    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("all eap_aka_prime tests passed\n");
    return 0;
}
