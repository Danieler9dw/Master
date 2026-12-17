#define _POSIX_C_SOURCE 200809L

#include "radius.h"

#include "crypto.h"
#include "eap.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define RADIUS_HEADER_LEN 20
#define RADIUS_MAX_PACKET_LEN 4096
#define RADIUS_EAP_MAX_LEN 2048
#define RADIUS_STATE_LEN 16
#define RADIUS_ACCESS_REQUEST 1
#define RADIUS_ACCESS_ACCEPT 2
#define RADIUS_ACCESS_REJECT 3
#define RADIUS_ACCESS_CHALLENGE 11
#define RADIUS_ATTR_STATE 24
#define RADIUS_ATTR_EAP_MESSAGE 79
#define RADIUS_ATTR_MESSAGE_AUTHENTICATOR 80
#define RADIUS_ATTR_VENDOR_SPECIFIC 26
#define RADIUS_VENDOR_MICROSOFT 311
#define RADIUS_VENDOR_MPPE_SEND_KEY 16
#define RADIUS_VENDOR_MPPE_RECV_KEY 17
#define RADIUS_SESSION_LIFETIME 300
#define RADIUS_SESSION_EXCHANGES 2
#define RADIUS_CACHED_REPLY_LEN 512

typedef struct {
    in_port_t client_port;
    uint8_t request_id;
    uint8_t request_authenticator[16];
    uint8_t message_authenticator[16];
    uint8_t reply[RADIUS_CACHED_REPLY_LEN];
    size_t reply_len;
} radius_exchange_cache_t;

typedef struct radius_session {
    uint8_t state[RADIUS_STATE_LEN];
    struct in_addr client_address;
    time_t expires_at;
    eap_aka_prime_session_t aka;
    radius_exchange_cache_t exchanges[RADIUS_SESSION_EXCHANGES];
    size_t exchange_count;
    int complete;
    struct radius_session *next;
} radius_session_t;

struct tac_radius_server {
    const tac_config_t *config;
    int fd;
    eap_aka_prime_backend_fn backend;
    void *backend_context;
    radius_session_t *sessions;
};

typedef struct {
    uint8_t eap[RADIUS_EAP_MAX_LEN];
    size_t eap_len;
    uint8_t state[RADIUS_STATE_LEN];
    size_t state_len;
    size_t message_authenticator_offset;
    int has_message_authenticator;
} radius_request_attrs_t;

static const tac_radius_client_t *find_client(const tac_config_t *cfg,
                                               struct in_addr address)
{
    for (const tac_radius_client_t *client = cfg->radius_clients; client;
         client = client->next) {
        if (client->address.s_addr == address.s_addr) {
            return client;
        }
    }
    return NULL;
}

static int parse_request_attributes(const uint8_t *packet, size_t packet_len,
                                   radius_request_attrs_t *out)
{
    memset(out, 0, sizeof(*out));
    size_t offset = RADIUS_HEADER_LEN;
    int eap_ended = 0;
    unsigned state_count = 0;

    while (offset < packet_len) {
        if (packet_len - offset < 2) {
            return -1;
        }
        uint8_t type = packet[offset];
        uint8_t attr_len = packet[offset + 1];
        if (attr_len < 2 || attr_len > packet_len - offset) {
            return -1;
        }
        const uint8_t *value = packet + offset + 2;
        size_t value_len = attr_len - 2;

        if (type == RADIUS_ATTR_EAP_MESSAGE) {
            if (eap_ended || value_len == 0 ||
                value_len > sizeof(out->eap) - out->eap_len) {
                return -1;
            }
            memcpy(out->eap + out->eap_len, value, value_len);
            out->eap_len += value_len;
        } else {
            if (out->eap_len != 0) {
                eap_ended = 1;
            }
            if (type == RADIUS_ATTR_STATE) {
                state_count++;
                if (state_count > 1 || value_len != RADIUS_STATE_LEN) {
                    return -1;
                }
                memcpy(out->state, value, value_len);
                out->state_len = value_len;
            } else if (type == RADIUS_ATTR_MESSAGE_AUTHENTICATOR) {
                if (out->has_message_authenticator || value_len != 16) {
                    return -1;
                }
                out->has_message_authenticator = 1;
                out->message_authenticator_offset = offset + 2;
            }
        }
        offset += attr_len;
    }
    return offset == packet_len && out->eap_len != 0 &&
           out->has_message_authenticator ? 0 : -1;
}

static int verify_message_authenticator(const uint8_t *packet, size_t packet_len,
                                       const radius_request_attrs_t *attrs,
                                       const char *secret)
{
    uint8_t copy[RADIUS_MAX_PACKET_LEN];
    uint8_t expected[16];
    size_t secret_len = strlen(secret);
    if (packet_len > sizeof(copy)) {
        return -1;
    }
    memcpy(copy, packet, packet_len);
    memset(copy + attrs->message_authenticator_offset, 0, sizeof(expected));
    int rc = tac_hmac_md5((const uint8_t *)secret, secret_len, copy,
                          packet_len, expected);
    int valid = rc == 0 && tac_constant_time_equal(
        expected, packet + attrs->message_authenticator_offset, sizeof(expected));
    OPENSSL_cleanse(expected, sizeof(expected));
    OPENSSL_cleanse(copy, packet_len);
    return valid ? 0 : -1;
}

static int append_radius_attr(uint8_t *packet, size_t cap, size_t *offset,
                              uint8_t type, const uint8_t *value,
                              size_t value_len)
{
    if (value_len > 253 || *offset > cap || cap - *offset < value_len + 2) {
        return -1;
    }
    packet[*offset] = type;
    packet[*offset + 1] = (uint8_t)(value_len + 2);
    if (value_len != 0) {
        memcpy(packet + *offset + 2, value, value_len);
    }
    *offset += value_len + 2;
    return 0;
}

static int append_eap_attrs(uint8_t *packet, size_t cap, size_t *offset,
                            const uint8_t *eap, size_t eap_len)
{
    while (eap_len != 0) {
        size_t chunk_len = eap_len > 253 ? 253 : eap_len;
        if (append_radius_attr(packet, cap, offset, RADIUS_ATTR_EAP_MESSAGE,
                               eap, chunk_len) != 0) {
            return -1;
        }
        eap += chunk_len;
        eap_len -= chunk_len;
    }
    return 0;
}

static int append_mppe_key(uint8_t *packet, size_t cap, size_t *offset,
                           const char *secret,
                           const uint8_t request_authenticator[16],
                           uint8_t vendor_type, const uint8_t key[32],
                           const uint8_t salt[2])
{
    uint8_t plain[48] = {0};
    uint8_t encrypted[48];
    uint8_t hash_input[TAC_MAX_RADIUS_SECRET_LEN + 66];
    uint8_t digest[16];
    uint8_t value[56] = {0};
    size_t secret_len = strlen(secret);
    if (secret_len > sizeof(hash_input) - 66) {
        return -1;
    }
    plain[0] = 32;
    memcpy(plain + 1, key, 32);

    size_t input_len = secret_len;
    memcpy(hash_input, secret, secret_len);
    memcpy(hash_input + input_len, request_authenticator, 16);
    input_len += 16;
    memcpy(hash_input + input_len, salt, 2);
    input_len += 2;
    if (tac_md5(hash_input, input_len, digest) != 0) {
        goto fail;
    }
    for (size_t block = 0; block < sizeof(plain); block += 16) {
        if (block != 0) {
            memcpy(hash_input, secret, secret_len);
            memcpy(hash_input + secret_len, encrypted + block - 16, 16);
            if (tac_md5(hash_input, secret_len + 16, digest) != 0) {
                goto fail;
            }
        }
        for (size_t i = 0; i < 16; i++) {
            encrypted[block + i] = plain[block + i] ^ digest[i];
        }
    }

    value[0] = 0;
    value[1] = 0;
    value[2] = (uint8_t)(RADIUS_VENDOR_MICROSOFT >> 8);
    value[3] = (uint8_t)RADIUS_VENDOR_MICROSOFT;
    value[4] = vendor_type;
    value[5] = 52;
    value[6] = salt[0];
    value[7] = salt[1];
    memcpy(value + 8, encrypted, sizeof(encrypted));
    if (append_radius_attr(packet, cap, offset, RADIUS_ATTR_VENDOR_SPECIFIC,
                           value, sizeof(value)) != 0) {
        goto fail;
    }
    OPENSSL_cleanse(plain, sizeof(plain));
    OPENSSL_cleanse(encrypted, sizeof(encrypted));
    OPENSSL_cleanse(hash_input, sizeof(hash_input));
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(value, sizeof(value));
    OPENSSL_cleanse(value, sizeof(value));
    return 0;

fail:
    OPENSSL_cleanse(plain, sizeof(plain));
    OPENSSL_cleanse(encrypted, sizeof(encrypted));
    OPENSSL_cleanse(hash_input, sizeof(hash_input));
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(value, sizeof(value));
    return -1;
}

static int create_mppe_salts(uint8_t send_salt[2], uint8_t recv_salt[2])
{
    for (unsigned attempt = 0; attempt < 32; attempt++) {
        if (tac_random_bytes(send_salt, 2) != 0 ||
            tac_random_bytes(recv_salt, 2) != 0) {
            return -1;
        }
        send_salt[0] |= 0x80;
        recv_salt[0] |= 0x80;
        if (memcmp(send_salt, recv_salt, 2) != 0) {
            return 0;
        }
    }
    return -1;
}

static int build_reply(const uint8_t request[RADIUS_HEADER_LEN],
                       const char *secret, uint8_t code,
                       const uint8_t *eap, size_t eap_len,
                       const uint8_t *state, size_t state_len,
                       const eap_aka_prime_keys_t *keys,
                       uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
    if (reply_cap > RADIUS_MAX_PACKET_LEN) {
        reply_cap = RADIUS_MAX_PACKET_LEN;
    }
    if (reply_cap < RADIUS_HEADER_LEN) {
        return -1;
    }
    memset(reply, 0, RADIUS_HEADER_LEN);
    reply[0] = code;
    reply[1] = request[1];
    memcpy(reply + 4, request + 4, 16);
    size_t offset = RADIUS_HEADER_LEN;

    if (keys) {
        uint8_t send_salt[2], recv_salt[2];
        if (create_mppe_salts(send_salt, recv_salt) != 0 ||
            append_mppe_key(reply, reply_cap, &offset, secret, request + 4,
                            RADIUS_VENDOR_MPPE_RECV_KEY, keys->msk,
                            recv_salt) != 0 ||
            append_mppe_key(reply, reply_cap, &offset, secret, request + 4,
                            RADIUS_VENDOR_MPPE_SEND_KEY, keys->msk + 32,
                            send_salt) != 0) {
            OPENSSL_cleanse(send_salt, sizeof(send_salt));
            OPENSSL_cleanse(recv_salt, sizeof(recv_salt));
            return -1;
        }
        OPENSSL_cleanse(send_salt, sizeof(send_salt));
        OPENSSL_cleanse(recv_salt, sizeof(recv_salt));
    }

    if (append_eap_attrs(reply, reply_cap, &offset, eap, eap_len) != 0 ||
        (state_len != 0 &&
         append_radius_attr(reply, reply_cap, &offset, RADIUS_ATTR_STATE,
                            state, state_len) != 0) ||
        offset + 18 > reply_cap || offset + 18 > RADIUS_MAX_PACKET_LEN) {
        return -1;
    }
    size_t message_authenticator_offset = offset + 2;
    reply[offset] = RADIUS_ATTR_MESSAGE_AUTHENTICATOR;
    reply[offset + 1] = 18;
    memset(reply + message_authenticator_offset, 0, 16);
    offset += 18;
    reply[2] = (uint8_t)(offset >> 8);
    reply[3] = (uint8_t)offset;

    uint8_t message_authenticator[16];
    if (tac_hmac_md5((const uint8_t *)secret, strlen(secret),
                     reply, offset, message_authenticator) != 0) {
        return -1;
    }
    memcpy(reply + message_authenticator_offset, message_authenticator,
           sizeof(message_authenticator));
    OPENSSL_cleanse(message_authenticator, sizeof(message_authenticator));

    size_t secret_len = strlen(secret);
    uint8_t response_input[RADIUS_MAX_PACKET_LEN + TAC_MAX_RADIUS_SECRET_LEN];
    memcpy(response_input, reply, offset);
    memcpy(response_input + offset, secret, secret_len);
    uint8_t response_authenticator[16];
    int rc = tac_md5(response_input, offset + secret_len,
                     response_authenticator);
    OPENSSL_cleanse(response_input, offset + secret_len);
    if (rc != 0) {
        return -1;
    }
    memcpy(reply + 4, response_authenticator, sizeof(response_authenticator));
    OPENSSL_cleanse(response_authenticator, sizeof(response_authenticator));
    *reply_len = offset;
    return 0;
}

static void expire_sessions(tac_radius_server_t *server, time_t now)
{
    radius_session_t **cursor = &server->sessions;
    while (*cursor) {
        radius_session_t *session = *cursor;
        if (session->expires_at <= now) {
            *cursor = session->next;
            eap_aka_prime_session_clear(&session->aka);
            OPENSSL_cleanse(session, sizeof(*session));
            free(session);
        } else {
            cursor = &session->next;
        }
    }
}

static radius_session_t *find_session(tac_radius_server_t *server,
                                      const uint8_t state[RADIUS_STATE_LEN],
                                      struct in_addr client_address)
{
    for (radius_session_t *session = server->sessions; session;
         session = session->next) {
        if (session->client_address.s_addr == client_address.s_addr &&
            tac_constant_time_equal(session->state, state, RADIUS_STATE_LEN)) {
            return session;
        }
    }
    return NULL;
}

static radius_session_t *find_duplicate(tac_radius_server_t *server,
                                        const struct sockaddr_in *peer,
                                        const uint8_t *request,
                                        const radius_request_attrs_t *attrs)
{
    for (radius_session_t *session = server->sessions; session;
         session = session->next) {
        if (session->client_address.s_addr != peer->sin_addr.s_addr) {
            continue;
        }
        for (size_t i = 0; i < session->exchange_count; i++) {
            radius_exchange_cache_t *exchange = &session->exchanges[i];
            if (exchange->client_port == peer->sin_port &&
                exchange->request_id == request[1] &&
                tac_constant_time_equal(exchange->request_authenticator,
                                        request + 4, 16) &&
                tac_constant_time_equal(exchange->message_authenticator,
                                        request + attrs->message_authenticator_offset,
                                        16)) {
                return session;
            }
        }
    }
    return NULL;
}

static void remove_session(tac_radius_server_t *server,
                           radius_session_t *target)
{
    radius_session_t **cursor = &server->sessions;
    while (*cursor && *cursor != target) {
        cursor = &(*cursor)->next;
    }
    if (*cursor) {
        *cursor = target->next;
    }
    eap_aka_prime_session_clear(&target->aka);
    OPENSSL_cleanse(target, sizeof(*target));
    free(target);
}

static int cache_reply(radius_session_t *session,
                       const struct sockaddr_in *peer,
                       const uint8_t *request,
                       const radius_request_attrs_t *attrs,
                       const uint8_t *reply, size_t reply_len)
{
    if (reply_len > RADIUS_CACHED_REPLY_LEN) {
        return -1;
    }
    radius_exchange_cache_t *exchange = NULL;
    for (size_t i = 0; i < session->exchange_count; i++) {
        radius_exchange_cache_t *current = &session->exchanges[i];
        if (current->client_port == peer->sin_port &&
            current->request_id == request[1] &&
            tac_constant_time_equal(current->request_authenticator,
                                    request + 4, 16) &&
            tac_constant_time_equal(current->message_authenticator,
                                    request + attrs->message_authenticator_offset,
                                    16)) {
            exchange = current;
            break;
        }
    }
    if (!exchange) {
        if (session->exchange_count == RADIUS_SESSION_EXCHANGES) {
            return -1;
        }
        exchange = &session->exchanges[session->exchange_count++];
    }
    exchange->client_port = peer->sin_port;
    exchange->request_id = request[1];
    memcpy(exchange->request_authenticator, request + 4, 16);
    memcpy(exchange->message_authenticator,
           request + attrs->message_authenticator_offset, 16);
    memcpy(exchange->reply, reply, reply_len);
    exchange->reply_len = reply_len;
    return 0;
}

static radius_session_t *new_session(tac_radius_server_t *server,
                                     const struct sockaddr_in *peer)
{
    radius_session_t *session = calloc(1, sizeof(*session));
    if (!session) {
        return NULL;
    }
    session->client_address = peer->sin_addr;
    session->expires_at = time(NULL) + RADIUS_SESSION_LIFETIME;
    for (unsigned attempt = 0; attempt < 8; attempt++) {
        if (tac_random_bytes(session->state, sizeof(session->state)) != 0) {
            break;
        }
        int collision = 0;
        for (radius_session_t *it = server->sessions; it; it = it->next) {
            if (tac_constant_time_equal(it->state, session->state,
                                        sizeof(session->state))) {
                collision = 1;
                break;
            }
        }
        if (!collision) {
            return session;
        }
    }
    OPENSSL_cleanse(session, sizeof(*session));
    free(session);
    return NULL;
}

static int make_eap_terminal(uint8_t code, uint8_t identifier,
                             uint8_t packet[4], size_t *packet_len)
{
    size_t len = code == EAP_CODE_SUCCESS ?
        eap_encode_success(identifier, packet, 4) :
        eap_encode_failure(identifier, packet, 4);
    if (len == 0) {
        return -1;
    }
    *packet_len = len;
    return 0;
}

static int respond_failure(const uint8_t *request, const char *secret,
                           uint8_t identifier, uint8_t *reply,
                           size_t reply_cap, size_t *reply_len)
{
    uint8_t eap_failure[4];
    size_t eap_failure_len;
    if (make_eap_terminal(EAP_CODE_FAILURE, identifier,
                          eap_failure, &eap_failure_len) != 0) {
        return -1;
    }
    return build_reply(request, secret, RADIUS_ACCESS_REJECT, eap_failure,
                       eap_failure_len, NULL, 0, NULL,
                       reply, reply_cap, reply_len);
}

int tac_radius_server_create(const tac_config_t *cfg,
                             eap_aka_prime_backend_fn backend,
                             void *backend_context,
                             tac_radius_server_t **server_out)
{
    if (!cfg || !server_out) {
        return -1;
    }
    *server_out = NULL;
    tac_radius_server_t *server = calloc(1, sizeof(*server));
    if (!server) {
        return -1;
    }
    server->config = cfg;
    server->fd = -1;
    server->backend = backend;
    server->backend_context = backend_context;

    if (cfg->radius_port != 0) {
        if (cfg->radius_port < 0 || cfg->radius_port > 65535) {
            free(server);
            return -1;
        }
        server->fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (server->fd < 0) {
            perror("radius: socket");
            free(server);
            return -1;
        }
        int one = 1;
        (void)setsockopt(server->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons((uint16_t)cfg->radius_port);
        if (bind(server->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            perror("radius: bind");
            close(server->fd);
            free(server);
            return -1;
        }
    }
    *server_out = server;
    return 0;
}

int tac_radius_server_fd(const tac_radius_server_t *server)
{
    return server ? server->fd : -1;
}

int tac_radius_server_process_packet(tac_radius_server_t *server,
                                     const struct sockaddr_in *peer,
                                     const uint8_t *request, size_t request_len,
                                     uint8_t *reply, size_t reply_cap,
                                     size_t *reply_len)
{
    if (!server || !peer || !request || !reply || !reply_len) {
        return -1;
    }
    *reply_len = 0;
    if (request_len < RADIUS_HEADER_LEN ||
        request_len > RADIUS_MAX_PACKET_LEN ||
        request[0] != RADIUS_ACCESS_REQUEST ||
        (((size_t)request[2] << 8) | request[3]) != request_len) {
        return 0;
    }
    expire_sessions(server, time(NULL));
    const tac_radius_client_t *client = find_client(server->config,
                                                    peer->sin_addr);
    if (!client) {
        return 0;
    }

    radius_request_attrs_t attrs;
    if (parse_request_attributes(request, request_len, &attrs) != 0 ||
        verify_message_authenticator(request, request_len, &attrs,
                                    client->secret) != 0) {
        return 0;
    }
    radius_session_t *duplicate = find_duplicate(server, peer, request, &attrs);
    if (duplicate) {
        for (size_t i = 0; i < duplicate->exchange_count; i++) {
            radius_exchange_cache_t *exchange = &duplicate->exchanges[i];
            if (exchange->client_port == peer->sin_port &&
                exchange->request_id == request[1] &&
                tac_constant_time_equal(exchange->request_authenticator,
                                        request + 4, 16) &&
                tac_constant_time_equal(exchange->message_authenticator,
                                        request + attrs.message_authenticator_offset,
                                        16)) {
                if (exchange->reply_len > reply_cap) {
                    return -1;
                }
                memcpy(reply, exchange->reply, exchange->reply_len);
                *reply_len = exchange->reply_len;
                return 1;
            }
        }
        return -1;
    }

    eap_header_t eap_header;
    const uint8_t *type_data;
    size_t type_data_len;
    if (eap_decode(attrs.eap, attrs.eap_len, &eap_header,
                   &type_data, &type_data_len) != 0 ||
        eap_header.code != EAP_CODE_RESPONSE) {
        return 0;
    }

    if (attrs.state_len == 0) {
        if (eap_header.type != 1 || type_data_len == 0 ||
            !server->backend || server->config->aka_network_name[0] == '\0') {
            return respond_failure(request, client->secret,
                                   eap_header.identifier, reply,
                                   reply_cap, reply_len) == 0 ? 1 : -1;
        }
        radius_session_t *session = new_session(server, peer);
        if (!session) {
            return -1;
        }
        uint8_t challenge[2048];
        size_t challenge_len = 0;
        if (eap_aka_prime_start(&session->aka,
                                (uint8_t)(eap_header.identifier + 1),
                                type_data, type_data_len,
                                (const uint8_t *)server->config->aka_network_name,
                                strlen(server->config->aka_network_name),
                                server->backend, server->backend_context,
                                challenge, sizeof(challenge),
                                &challenge_len) != 0) {
            OPENSSL_cleanse(session, sizeof(*session));
            free(session);
            return respond_failure(request, client->secret,
                                   eap_header.identifier, reply,
                                   reply_cap, reply_len) == 0 ? 1 : -1;
        }
        session->next = server->sessions;
        server->sessions = session;
        int rc = build_reply(request, client->secret, RADIUS_ACCESS_CHALLENGE,
                             challenge, challenge_len, session->state,
                             sizeof(session->state), NULL, reply, reply_cap,
                             reply_len);
        OPENSSL_cleanse(challenge, sizeof(challenge));
        if (rc != 0) {
            remove_session(server, session);
            return -1;
        }
        if (cache_reply(session, peer, request, &attrs, reply, *reply_len) != 0) {
            remove_session(server, session);
            return -1;
        }
        return 1;
    }

    radius_session_t *session = find_session(server, attrs.state,
                                             peer->sin_addr);
    if (!session || session->complete) {
        return respond_failure(request, client->secret,
                               eap_header.identifier, reply,
                               reply_cap, reply_len) == 0 ? 1 : -1;
    }

    eap_aka_prime_keys_t keys;
    int auth_rc = eap_aka_prime_process_response(&session->aka, attrs.eap,
                                                 attrs.eap_len, &keys);
    int result;
    if (auth_rc == 0) {
        uint8_t eap_success[4];
        size_t eap_success_len;
        if (make_eap_terminal(EAP_CODE_SUCCESS, eap_header.identifier,
                              eap_success, &eap_success_len) != 0) {
            OPENSSL_cleanse(&keys, sizeof(keys));
            remove_session(server, session);
            return -1;
        }
        result = build_reply(request, client->secret, RADIUS_ACCESS_ACCEPT,
                             eap_success, eap_success_len, NULL, 0, &keys,
                             reply, reply_cap, reply_len);
        OPENSSL_cleanse(&keys, sizeof(keys));
    } else {
        result = respond_failure(request, client->secret,
                                 eap_header.identifier, reply,
                                 reply_cap, reply_len);
    }
    eap_aka_prime_session_clear(&session->aka);
    if (result != 0 ||
        cache_reply(session, peer, request, &attrs, reply, *reply_len) != 0) {
        remove_session(server, session);
        return -1;
    }
    session->complete = 1;
    return 1;
}

int tac_radius_server_receive(tac_radius_server_t *server)
{
    if (!server || server->fd < 0) {
        return -1;
    }
    uint8_t request[RADIUS_MAX_PACKET_LEN];
    uint8_t reply[RADIUS_MAX_PACKET_LEN];
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t received = recvfrom(server->fd, request, sizeof(request), 0,
                                (struct sockaddr *)&peer, &peer_len);
    if (received < 0) {
        if (errno == EINTR) {
            return 0;
        }
        perror("radius: recvfrom");
        return -1;
    }
    size_t reply_len = 0;
    int rc = tac_radius_server_process_packet(server, &peer, request,
                                              (size_t)received, reply,
                                              sizeof(reply), &reply_len);
    OPENSSL_cleanse(request, sizeof(request));
    if (rc <= 0) {
        OPENSSL_cleanse(reply, sizeof(reply));
        return rc;
    }
    ssize_t sent = sendto(server->fd, reply, reply_len, 0,
                          (struct sockaddr *)&peer, peer_len);
    OPENSSL_cleanse(reply, sizeof(reply));
    if (sent < 0 || (size_t)sent != reply_len) {
        perror("radius: sendto");
        return -1;
    }
    return 1;
}

void tac_radius_server_destroy(tac_radius_server_t *server)
{
    if (!server) {
        return;
    }
    if (server->fd >= 0) {
        close(server->fd);
    }
    radius_session_t *session = server->sessions;
    while (session) {
        radius_session_t *next = session->next;
        eap_aka_prime_session_clear(&session->aka);
        OPENSSL_cleanse(session, sizeof(*session));
        free(session);
        session = next;
    }
    OPENSSL_cleanse(server, sizeof(*server));
    free(server);
}
