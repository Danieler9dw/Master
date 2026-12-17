#ifndef TAC_SERVER_H
#define TAC_SERVER_H

#include "config.h"

/* Serves TACACS+ over TCP and optional RADIUS/EAP over UDP. TCP clients are
 * handled in forked children; the parent owns the RADIUS session table.
 * Returns -1 on a fatal setup error; otherwise never returns. */
int tac_server_run(const tac_config_t *cfg);

#endif
