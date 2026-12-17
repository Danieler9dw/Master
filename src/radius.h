#ifndef TAC_RADIUS_H
#define TAC_RADIUS_H

#include "config.h"
#include "eap_aka_prime.h"

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

typedef struct tac_radius_server tac_radius_server_t;

int tac_radius_server_create(const tac_config_t *cfg,
                             eap_aka_prime_backend_fn backend,
                             void *backend_context,
                             tac_radius_server_t **server_out);
int tac_radius_server_fd(const tac_radius_server_t *server);
int tac_radius_server_process_packet(tac_radius_server_t *server,
                                     const struct sockaddr_in *peer,
                                     const uint8_t *request, size_t request_len,
                                     uint8_t *reply, size_t reply_cap,
                                     size_t *reply_len);
int tac_radius_server_receive(tac_radius_server_t *server);
void tac_radius_server_destroy(tac_radius_server_t *server);

#endif
