#include "config.h"
#include "crypto.h"
#include "eap.h"
#include "eap_aka_prime.h"
#include "eap_aka_test_backend.h"
#include "eap_attr.h"
#include "radius.h"

#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

#define RADIUS_HEADER_LEN 20
#define RADIUS_ACCESS_REQUEST 1
#define RADIUS_ACCESS_ACCEPT 2
#define RADIUS_ACCESS_REJECT 3
#define RADIUS_ACCESS_CHALLENGE 11
#define RADIUS_ATTR_STATE 24
#define RADIUS_ATTR_VENDOR_SPECIFIC 26
#define RADIUS_ATTR_EAP_MESSAGE 79
#define RADIUS_ATTR_MESSAGE_AUTHENTICATOR 80

typedef struct {
    uint8_t eap[2048];
    size_t eap_len;
    uint8_t state[16];
    size_t state_len;
    uint8_t recv_key_attr[64];
    size_t recv_key_attr_len;
    uint8_t send_key_attr[64];
    size_t send_key_attr_len;
} parsed_reply_t;

static int append_attr(uint8_t *packet, size_t cap, size_t *offset,
                       uint8_t type, const uint8_t *value, size_t value_len)
{
    if (value_len > 253 || *offset > cap || cap - *offset < value_len + 2) {
        return -1;
    }
    packet[*offset] = type;
    packet[*offset + 1] = (uint8_t)(value_len + 2);
    memcpy(packet + *offset + 2, value, value_len);
    *offset += value_len + 2;
    return 0;
}

static int finish_request(uint8_t *packet, size_t *packet_len, uint8_t id,
                          const uint8_t *eap, size_t eap_len,
                          const uint8_t *state, size_t state_len,
                          int corrupt_message_authenticator)
{
    const char secret[] = "radius-test-secret";
    memset(packet, 0, RADIUS_HEADER_LEN);
    packet[0] = RADIUS_ACCESS_REQUEST;
    packet[1] = id;
    for (size_t i = 0; i < 16; i++) {
        packet[4 + i] = (uint8_t)(id * 17 + i + 1);
    }
    size_t offset = RADIUS_HEADER_LEN;
    if (state_len != 0 &&
        append_attr(packet, 4096, &offset, RADIUS_ATTR_STATE,
                    state, state_len) != 0) {
        return -1;
    }
    if (append_attr(packet, 4096, &offset, RADIUS_ATTR_EAP_MESSAGE,
                    eap, eap_len) != 0) {
        return -1;
    }
    size_t mac_offset = offset + 2;
    uint8_t zero_mac[16] = {0};
    if (append_attr(packet, 4096, &offset, RADIUS_ATTR_MESSAGE_AUTHENTICATOR,
                    zero_mac, sizeof(zero_mac)) != 0) {
        return -1;
    }
    packet[2] = (uint8_t)(offset >> 8);
    packet[3] = (uint8_t)offset;
    uint8_t mac[16];
    if (tac_hmac_md5((const uint8_t *)secret, strlen(secret),
                     packet, offset, mac) != 0) {
        return -1;
    }
    memcpy(packet + mac_offset, mac, sizeof(mac));
    if (corrupt_message_authenticator) {
        packet[mac_offset] ^= 0x80;
    }
    *packet_len = offset;
    return 0;
}

static int parse_and_verify_reply(const uint8_t *reply, size_t reply_len,
                                  const uint8_t request_auth[16],
                                  parsed_reply_t *parsed)
{
    const char secret[] = "radius-test-secret";
    if (reply_len < RADIUS_HEADER_LEN ||
        (((size_t)reply[2] << 8) | reply[3]) != reply_len) {
        return -1;
    }
    memset(parsed, 0, sizeof(*parsed));
    uint8_t copy[4096 + TAC_MAX_RADIUS_SECRET_LEN];
    if (reply_len > sizeof(copy)) {
        return -1;
    }
    memcpy(copy, reply, reply_len);
    memcpy(copy + 4, request_auth, 16);

    size_t offset = RADIUS_HEADER_LEN;
    size_t ma_offset = 0;
    int found_ma = 0;
    while (offset < reply_len) {
        if (reply_len - offset < 2) {
            return -1;
        }
        uint8_t type = reply[offset];
        uint8_t attr_len = reply[offset + 1];
        if (attr_len < 2 || attr_len > reply_len - offset) {
            return -1;
        }
        const uint8_t *value = reply + offset + 2;
        size_t value_len = attr_len - 2;
        if (type == RADIUS_ATTR_EAP_MESSAGE) {
            if (value_len > sizeof(parsed->eap) - parsed->eap_len) {
                return -1;
            }
            memcpy(parsed->eap + parsed->eap_len, value, value_len);
            parsed->eap_len += value_len;
        } else if (type == RADIUS_ATTR_STATE) {
            if (parsed->state_len != 0 || value_len != sizeof(parsed->state)) {
                return -1;
            }
            memcpy(parsed->state, value, value_len);
            parsed->state_len = value_len;
        } else if (type == RADIUS_ATTR_MESSAGE_AUTHENTICATOR) {
            if (found_ma || value_len != 16) {
                return -1;
            }
            found_ma = 1;
            ma_offset = offset + 2;
            memset(copy + ma_offset, 0, 16);
        } else if (type == RADIUS_ATTR_VENDOR_SPECIFIC && value_len >= 6 &&
                   value[0] == 0 && value[1] == 0 &&
                   value[2] == 1 && value[3] == 55) {
            if (value[4] == 17) {
                memcpy(parsed->recv_key_attr, value, value_len);
                parsed->recv_key_attr_len = value_len;
            } else if (value[4] == 16) {
                memcpy(parsed->send_key_attr, value, value_len);
                parsed->send_key_attr_len = value_len;
            }
        }
        offset += attr_len;
    }
    if (!found_ma) {
        return -1;
    }
    uint8_t expected_ma[16];
    if (tac_hmac_md5((const uint8_t *)secret, strlen(secret),
                     copy, reply_len, expected_ma) != 0 ||
        !tac_constant_time_equal(expected_ma, reply + ma_offset, 16)) {
        return -1;
    }

    memcpy(copy + 4, request_auth, 16);
    memcpy(copy + ma_offset, reply + ma_offset, 16);
    size_t secret_len = strlen(secret);
    memcpy(copy + reply_len, secret, secret_len);
    uint8_t expected_response_auth[16];
    if (tac_md5(copy, reply_len + secret_len, expected_response_auth) != 0 ||
        !tac_constant_time_equal(expected_response_auth, reply + 4, 16)) {
        return -1;
    }
    return 0;
}

static int make_aka_response(const uint8_t *challenge, size_t challenge_len,
                             const uint8_t *identity, size_t identity_len,
                             uint8_t *response, size_t response_cap,
                             size_t *response_len)
{
    const uint8_t ck[16] = {
        0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,
        0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0
    };
    const uint8_t ik[16] = {
        0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,
        0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0
    };
    const uint8_t res[8] = {
        0xd0,0xd0,0xd0,0xd0,0xd0,0xd0,0xd0,0xd0
    };
    const uint8_t network_name[] = "WLAN";
    eap_header_t header;
    const uint8_t *type_data;
    size_t type_data_len;
    if (eap_decode(challenge, challenge_len, &header, &type_data,
                   &type_data_len) != 0 || header.type != 50 ||
        header.code != EAP_CODE_REQUEST || type_data_len < 3 ||
        type_data[0] != 1) {
        return -1;
    }
    uint8_t autn[16] = {0};
    eap_attr_iter_t iter;
    eap_attr_t attr;
    eap_attr_iter_init(&iter, type_data + 3, type_data_len - 3);
    int found_autn = 0;
    while (eap_attr_iter_next(&iter, &attr) == 1) {
        if (attr.type == 2) {
            if (attr.value_len != 18 || attr.value[0] != 0 ||
                attr.value[1] != 0) {
                return -1;
            }
            memcpy(autn, attr.value + 2, sizeof(autn));
            found_autn = 1;
        }
    }
    if (!found_autn) {
        return -1;
    }
    eap_aka_prime_keys_t keys;
    uint8_t ck_prime[16], ik_prime[16];
    if (eap_aka_prime_derive_ck_ik(ck, ik, network_name,
                                   sizeof(network_name) - 1, autn,
                                   ck_prime, ik_prime) != 0 ||
        eap_aka_prime_derive_keys(ck_prime, ik_prime, identity,
                                  identity_len, &keys) != 0) {
        return -1;
    }

    uint8_t type_data_out[128] = {1, 0, 0};
    size_t attr_offset = 3;
    uint8_t res_value[10] = {0, 64};
    memcpy(res_value + 2, res, sizeof(res));
    if (eap_attr_append(type_data_out, sizeof(type_data_out), &attr_offset,
                        3, res_value, sizeof(res_value)) != 0) {
        return -1;
    }
    size_t mac_attr_offset = attr_offset;
    uint8_t mac_value[18] = {0};
    if (eap_attr_append(type_data_out, sizeof(type_data_out), &attr_offset,
                        11, mac_value, sizeof(mac_value)) != 0) {
        return -1;
    }
    *response_len = eap_encode_response(header.identifier, 50, type_data_out,
                                        attr_offset, response, response_cap);
    size_t mac_offset = 9 + mac_attr_offset;
    int rc = *response_len == 0 ? -1 :
        eap_aka_prime_compute_mac(keys.k_aut, response, *response_len,
                                  mac_offset, response + mac_offset);
    OPENSSL_cleanse(&keys, sizeof(keys));
    OPENSSL_cleanse(ck_prime, sizeof(ck_prime));
    OPENSSL_cleanse(ik_prime, sizeof(ik_prime));
    return rc;
}

static int decrypt_mppe_key(const uint8_t *attr, size_t attr_len,
                            const uint8_t request_auth[16],
                            const uint8_t *expected_key, size_t key_len)
{
    const char secret[] = "radius-test-secret";
    if (attr_len != 56 || (attr[4] != 16 && attr[4] != 17) ||
        attr[5] != 52 || (attr[6] & 0x80) == 0) {
        return -1;
    }
    uint8_t hash_input[TAC_MAX_RADIUS_SECRET_LEN + 18];
    uint8_t digest[16];
    uint8_t plain[48];
    size_t secret_len = strlen(secret);
    size_t input_len = secret_len;
    memcpy(hash_input, secret, secret_len);
    memcpy(hash_input + input_len, request_auth, 16);
    input_len += 16;
    memcpy(hash_input + input_len, attr + 6, 2);
    input_len += 2;
    for (size_t block = 0; block < sizeof(plain); block += 16) {
        if (block != 0) {
            memcpy(hash_input, secret, secret_len);
            memcpy(hash_input + secret_len, attr + 8 + block - 16, 16);
            input_len = secret_len + 16;
        }
        if (tac_md5(hash_input, input_len, digest) != 0) {
            return -1;
        }
        for (size_t i = 0; i < 16; i++) {
            plain[block + i] = attr[8 + block + i] ^ digest[i];
        }
    }
    int ok = plain[0] == key_len &&
             tac_constant_time_equal(plain + 1, expected_key, key_len);
    OPENSSL_cleanse(hash_input, sizeof(hash_input));
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(plain, sizeof(plain));
    return ok ? 0 : -1;
}

static int test_radius_eap_exchange(void)
{
    const char secret[] = "radius-test-secret";
    static const uint8_t identity[] = "aka-test@example.invalid";
    tac_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.aka_network_name, "WLAN");
    tac_radius_client_t client;
    memset(&client, 0, sizeof(client));
    inet_pton(AF_INET, "127.0.0.1", &client.address);
    strcpy(client.secret, secret);
    cfg.radius_clients = &client;
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_addr = client.address;

    tac_radius_server_t *server = NULL;
    if (tac_radius_server_create(&cfg, eap_aka_test_backend, NULL, &server) != 0) {
        fprintf(stderr, "FAIL: could not create RADIUS engine\n");
        return -1;
    }

    uint8_t eap_identity[128];
    size_t eap_identity_len = eap_encode_response(
        9, 1, identity, sizeof(identity) - 1, eap_identity, sizeof(eap_identity));
    uint8_t request[4096], reply[4096];
    size_t request_len, reply_len;
    if (eap_identity_len == 0 ||
        finish_request(request, &request_len, 9, eap_identity,
                       eap_identity_len, NULL, 0, 0) != 0 ||
        tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len) != 1 ||
        reply[0] != RADIUS_ACCESS_CHALLENGE) {
        fprintf(stderr, "FAIL: RADIUS did not return an EAP challenge\n");
        tac_radius_server_destroy(server);
        return -1;
    }

    parsed_reply_t parsed;
    if (parse_and_verify_reply(reply, reply_len, request + 4, &parsed) != 0 ||
        parsed.state_len != 16 || parsed.eap_len == 0) {
        fprintf(stderr, "FAIL: invalid RADIUS challenge or authenticator\n");
        tac_radius_server_destroy(server);
        return -1;
    }
    uint8_t challenge_state[16];
    memcpy(challenge_state, parsed.state, sizeof(challenge_state));
    uint8_t challenge_reply[4096];
    size_t challenge_reply_len = reply_len;
    memcpy(challenge_reply, reply, reply_len);
    uint8_t identity_request[4096];
    size_t identity_request_len = request_len;
    memcpy(identity_request, request, request_len);
    if (tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len) != 1 ||
        reply_len != challenge_reply_len ||
        memcmp(reply, challenge_reply, reply_len) != 0) {
        fprintf(stderr, "FAIL: duplicate RADIUS request did not replay its challenge\n");
        tac_radius_server_destroy(server);
        return -1;
    }
    uint8_t aka_response[256];
    size_t aka_response_len = 0;
    int method_response_rc = make_aka_response(parsed.eap, parsed.eap_len, identity,
                                                sizeof(identity) - 1, aka_response,
                                                sizeof(aka_response), &aka_response_len);
    int request_rc = method_response_rc == 0 ?
        finish_request(request, &request_len, 10, aka_response,
                       aka_response_len, challenge_state, sizeof(challenge_state), 0) : -2;
    int radius_rc = request_rc == 0 ?
        tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len) : -2;
    if (method_response_rc != 0 || request_rc != 0 || radius_rc != 1 ||
        reply[0] != RADIUS_ACCESS_ACCEPT) {
        fprintf(stderr, "FAIL: valid AKA' response was not accepted (method=%d request=%d radius=%d code=%u)\n",
                method_response_rc, request_rc, radius_rc, reply[0]);
        tac_radius_server_destroy(server);
        return -1;
    }

    if (parse_and_verify_reply(reply, reply_len, request + 4, &parsed) != 0 ||
        parsed.eap_len != 4 ||
        parsed.eap[0] != EAP_CODE_SUCCESS ||
        parsed.recv_key_attr_len != 56 || parsed.send_key_attr_len != 56 ||
        memcmp(parsed.recv_key_attr + 6, parsed.send_key_attr + 6, 2) == 0) {
        fprintf(stderr, "FAIL: RADIUS success response omitted required keys\n");
        tac_radius_server_destroy(server);
        return -1;
    }
    const uint8_t ck[16] = {
        0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,
        0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0,0xc0
    };
    const uint8_t ik[16] = {
        0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,
        0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0,0xb0
    };
    uint8_t autn[16];
    memset(autn, 0xa0, sizeof(autn));
    uint8_t ck_prime[16], ik_prime[16];
    eap_aka_prime_keys_t keys;
    if (eap_aka_prime_derive_ck_ik(ck, ik, (const uint8_t *)"WLAN", 4,
                                   autn, ck_prime, ik_prime) != 0 ||
        eap_aka_prime_derive_keys(ck_prime, ik_prime, identity,
                                  sizeof(identity) - 1, &keys) != 0 ||
        decrypt_mppe_key(parsed.recv_key_attr, parsed.recv_key_attr_len,
                         request + 4, keys.msk, 32) != 0 ||
        decrypt_mppe_key(parsed.send_key_attr, parsed.send_key_attr_len,
                         request + 4, keys.msk + 32, 32) != 0) {
        fprintf(stderr, "FAIL: RADIUS MPPE keys were not encrypted correctly\n");
        OPENSSL_cleanse(&keys, sizeof(keys));
        tac_radius_server_destroy(server);
        return -1;
    }
    OPENSSL_cleanse(&keys, sizeof(keys));
    OPENSSL_cleanse(ck_prime, sizeof(ck_prime));
    OPENSSL_cleanse(ik_prime, sizeof(ik_prime));

    uint8_t accepted_reply[4096];
    size_t accepted_reply_len = reply_len;
    memcpy(accepted_reply, reply, reply_len);
    if (tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len) != 1 ||
        reply_len != accepted_reply_len ||
        memcmp(reply, accepted_reply, reply_len) != 0) {
        fprintf(stderr, "FAIL: duplicate RADIUS response did not replay its accept\n");
        tac_radius_server_destroy(server);
        return -1;
    }
    if (tac_radius_server_process_packet(server, &peer, identity_request,
                                         identity_request_len, reply,
                                         sizeof(reply), &reply_len) != 1 ||
        reply_len != challenge_reply_len ||
        memcmp(reply, challenge_reply, reply_len) != 0) {
        fprintf(stderr, "FAIL: delayed duplicate request did not replay its challenge\n");
        tac_radius_server_destroy(server);
        return -1;
    }
    if (finish_request(request, &request_len, 11, aka_response,
                       aka_response_len, challenge_state,
                       sizeof(challenge_state), 0) != 0 ||
        tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len) != 1 ||
        reply[0] != RADIUS_ACCESS_REJECT) {
        fprintf(stderr, "FAIL: replayed RADIUS State was not rejected\n");
        tac_radius_server_destroy(server);
        return -1;
    }
    OPENSSL_cleanse(challenge_state, sizeof(challenge_state));
    OPENSSL_cleanse(challenge_reply, sizeof(challenge_reply));
    OPENSSL_cleanse(accepted_reply, sizeof(accepted_reply));
    tac_radius_server_destroy(server);
    return 0;
}

static int test_bad_message_authenticator_is_dropped(void)
{
    const uint8_t identity[] = "aka-test@example.invalid";
    tac_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.aka_network_name, "WLAN");
    tac_radius_client_t client;
    memset(&client, 0, sizeof(client));
    inet_pton(AF_INET, "127.0.0.1", &client.address);
    strcpy(client.secret, "radius-test-secret");
    cfg.radius_clients = &client;
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_addr = client.address;

    tac_radius_server_t *server = NULL;
    if (tac_radius_server_create(&cfg, eap_aka_test_backend, NULL, &server) != 0) {
        return -1;
    }
    uint8_t eap_identity[128], request[4096], reply[4096];
    size_t eap_len = eap_encode_response(1, 1, identity, sizeof(identity) - 1,
                                         eap_identity, sizeof(eap_identity));
    size_t request_len, reply_len;
    int result = eap_len == 0 ||
        finish_request(request, &request_len, 1, eap_identity, eap_len,
                       NULL, 0, 1) != 0 ? -1 :
        tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len);
    tac_radius_server_destroy(server);
    if (result != 0) {
        fprintf(stderr, "FAIL: invalid Message-Authenticator was not dropped\n");
        return -1;
    }
    return 0;
}

static int test_missing_backend_fails_closed(void)
{
    const uint8_t identity[] = "aka-test@example.invalid";
    tac_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.aka_network_name, "WLAN");
    tac_radius_client_t client;
    memset(&client, 0, sizeof(client));
    inet_pton(AF_INET, "127.0.0.1", &client.address);
    strcpy(client.secret, "radius-test-secret");
    cfg.radius_clients = &client;
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_addr = client.address;

    tac_radius_server_t *server = NULL;
    if (tac_radius_server_create(&cfg, NULL, NULL, &server) != 0) {
        return -1;
    }
    uint8_t eap_identity[128], request[4096], reply[4096];
    size_t eap_len = eap_encode_response(1, 1, identity, sizeof(identity) - 1,
                                         eap_identity, sizeof(eap_identity));
    size_t request_len, reply_len;
    int result = eap_len == 0 ||
        finish_request(request, &request_len, 1, eap_identity, eap_len,
                       NULL, 0, 0) != 0 ? -1 :
        tac_radius_server_process_packet(server, &peer, request, request_len,
                                         reply, sizeof(reply), &reply_len);
    parsed_reply_t parsed;
    int valid_reply = result == 1 && reply[0] == RADIUS_ACCESS_REJECT &&
        parse_and_verify_reply(reply, reply_len, request + 4, &parsed) == 0 &&
        parsed.eap_len == 4 && parsed.eap[0] == EAP_CODE_FAILURE;
    tac_radius_server_destroy(server);
    if (!valid_reply) {
        fprintf(stderr, "FAIL: RADIUS did not fail closed without an AKA backend\n");
        return -1;
    }
    return 0;
}

int main(void)
{
    int failures = 0;
    failures += test_radius_eap_exchange() != 0;
    failures += test_bad_message_authenticator_is_dropped() != 0;
    failures += test_missing_backend_fails_closed() != 0;
    if (failures) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    printf("all radius tests passed\n");
    return 0;
}
