/* Minimal config file format:
 *
 *   key = <shared secret>
 *   port = <tcp port>          (optional, defaults to 49)
 *   user <name> <password>     (one line per user)
 *
 * Lines starting with '#' and blank lines are ignored.
 */
#ifndef TAC_CONFIG_H
#define TAC_CONFIG_H

#include <netinet/in.h>

#define TAC_MAX_KEY_LEN 128
#define TAC_MAX_USERNAME_LEN 64
#define TAC_MAX_PASSWORD_LEN 64
#define TAC_MAX_RADIUS_SECRET_LEN 128
#define TAC_MAX_NETWORK_NAME_LEN 128

typedef struct tac_user {
    char username[TAC_MAX_USERNAME_LEN];
    char password[TAC_MAX_PASSWORD_LEN];
    struct tac_user *next;
} tac_user_t;

typedef struct tac_radius_client {
    struct in_addr address;
    char secret[TAC_MAX_RADIUS_SECRET_LEN];
    struct tac_radius_client *next;
} tac_radius_client_t;

typedef struct {
    char key[TAC_MAX_KEY_LEN];
    int port;
    int radius_port;
    int aka_test_mode;
    char aka_network_name[TAC_MAX_NETWORK_NAME_LEN];
    tac_user_t *users;
    tac_radius_client_t *radius_clients;
} tac_config_t;

/* Returns 0 on success, -1 on error (a message is printed to stderr). */
int tac_config_load(const char *path, tac_config_t *cfg);
void tac_config_free(tac_config_t *cfg);

const tac_user_t *tac_config_find_user(const tac_config_t *cfg, const char *username);

#endif
