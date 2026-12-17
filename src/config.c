#define _POSIX_C_SOURCE 200809L

#include "config.h"

#include <errno.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_port(const char *text, int *port)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || !end || end == text || *end != '\0' || value < 0 || value > 65535) {
        return -1;
    }
    *port = (int)value;
    return 0;
}

static char *next_token(char **saveptr)
{
    char *tok;
    do {
        tok = strtok_r(NULL, " \t\r\n", saveptr);
    } while (tok != NULL && strcmp(tok, "=") == 0);
    return tok;
}

int tac_config_load(const char *path, tac_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->port = 49; /* the IANA-assigned TACACS+ port */
    cfg->radius_port = 0;

    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "tacacs: cannot open config file '%s': %s\n", path, strerror(errno));
        return -1;
    }

    char line[512];
    int lineno = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        char *saveptr;
        char *cmd = strtok_r(line, " \t\r\n", &saveptr);
        if (!cmd || cmd[0] == '#') {
            continue;
        }

        if (strcmp(cmd, "key") == 0) {
            char *val = next_token(&saveptr);
            if (!val) {
                fprintf(stderr, "tacacs: %s:%d: 'key' requires a value\n", path, lineno);
                fclose(f);
                return -1;
            }
            strncpy(cfg->key, val, sizeof(cfg->key) - 1);
        } else if (strcmp(cmd, "port") == 0) {
            char *val = next_token(&saveptr);
            if (!val || parse_port(val, &cfg->port) != 0 || cfg->port == 0) {
                fprintf(stderr, "tacacs: %s:%d: 'port' requires a value from 1 to 65535\n", path, lineno);
                fclose(f);
                return -1;
            }
        } else if (strcmp(cmd, "radius_port") == 0) {
            char *val = next_token(&saveptr);
            if (!val || parse_port(val, &cfg->radius_port) != 0) {
                fprintf(stderr, "tacacs: %s:%d: 'radius_port' requires a value from 0 to 65535\n", path, lineno);
                fclose(f);
                return -1;
            }
        } else if (strcmp(cmd, "aka_network_name") == 0) {
            char *val = next_token(&saveptr);
            if (!val || strlen(val) >= sizeof(cfg->aka_network_name)) {
                fprintf(stderr, "tacacs: %s:%d: 'aka_network_name' requires a non-empty name shorter than %zu bytes\n",
                        path, lineno, sizeof(cfg->aka_network_name));
                fclose(f);
                return -1;
            }
            strncpy(cfg->aka_network_name, val, sizeof(cfg->aka_network_name) - 1);
        } else if (strcmp(cmd, "aka_test_mode") == 0) {
            char *val = next_token(&saveptr);
            if (!val || (strcmp(val, "yes") != 0 && strcmp(val, "no") != 0)) {
                fprintf(stderr, "tacacs: %s:%d: 'aka_test_mode' must be 'yes' or 'no'\n", path, lineno);
                fclose(f);
                return -1;
            }
            cfg->aka_test_mode = strcmp(val, "yes") == 0;
        } else if (strcmp(cmd, "radius_client") == 0) {
            char *address = next_token(&saveptr);
            char *secret = next_token(&saveptr);
            if (!address || !secret || secret[0] == '\0' ||
                strlen(secret) >= TAC_MAX_RADIUS_SECRET_LEN) {
                fprintf(stderr, "tacacs: %s:%d: 'radius_client' requires <IPv4 address> <secret>\n",
                        path, lineno);
                fclose(f);
                return -1;
            }
            tac_radius_client_t *client = calloc(1, sizeof(*client));
            if (!client) {
                fclose(f);
                return -1;
            }
            if (inet_pton(AF_INET, address, &client->address) != 1) {
                fprintf(stderr, "tacacs: %s:%d: invalid RADIUS client IPv4 address '%s'\n",
                        path, lineno, address);
                free(client);
                fclose(f);
                return -1;
            }
            for (const tac_radius_client_t *existing = cfg->radius_clients;
                 existing; existing = existing->next) {
                if (existing->address.s_addr == client->address.s_addr) {
                    fprintf(stderr, "tacacs: %s:%d: duplicate RADIUS client '%s'\n",
                            path, lineno, address);
                    free(client);
                    fclose(f);
                    return -1;
                }
            }
            strncpy(client->secret, secret, sizeof(client->secret) - 1);
            client->next = cfg->radius_clients;
            cfg->radius_clients = client;
        } else if (strcmp(cmd, "user") == 0) {
            char *username = next_token(&saveptr);
            char *password = next_token(&saveptr);
            if (!username || !password) {
                fprintf(stderr, "tacacs: %s:%d: 'user' requires <name> <password>\n", path, lineno);
                fclose(f);
                return -1;
            }
            tac_user_t *u = calloc(1, sizeof(*u));
            if (!u) {
                fclose(f);
                return -1;
            }
            strncpy(u->username, username, sizeof(u->username) - 1);
            strncpy(u->password, password, sizeof(u->password) - 1);
            u->next = cfg->users;
            cfg->users = u;
        } else {
            fprintf(stderr, "tacacs: %s:%d: unknown directive '%s'\n", path, lineno, cmd);
            fclose(f);
            return -1;
        }
    }

    fclose(f);

    if (cfg->key[0] == '\0') {
        fprintf(stderr, "tacacs: config file '%s' must set 'key'\n", path);
        tac_config_free(cfg);
        return -1;
    }

    if (cfg->radius_port != 0 &&
        (!cfg->radius_clients || cfg->aka_network_name[0] == '\0')) {
        fprintf(stderr, "tacacs: config file '%s' must set 'radius_client' and 'aka_network_name' when RADIUS is enabled\n",
                path);
        tac_config_free(cfg);
        return -1;
    }

    return 0;
}

void tac_config_free(tac_config_t *cfg)
{
    tac_user_t *u = cfg->users;
    while (u) {
        tac_user_t *next = u->next;
        free(u);
        u = next;
    }
    cfg->users = NULL;
    tac_radius_client_t *client = cfg->radius_clients;
    while (client) {
        tac_radius_client_t *next = client->next;
        memset(client->secret, 0, sizeof(client->secret));
        free(client);
        client = next;
    }
    cfg->radius_clients = NULL;
}

const tac_user_t *tac_config_find_user(const tac_config_t *cfg, const char *username)
{
    for (const tac_user_t *u = cfg->users; u; u = u->next) {
        if (strcmp(u->username, username) == 0) {
            return u;
        }
    }
    return NULL;
}
