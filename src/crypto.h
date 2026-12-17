#ifndef TAC_CRYPTO_H
#define TAC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

int tac_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, uint8_t out[32]);
int tac_hmac_md5(const uint8_t *key, size_t key_len, const uint8_t *data,
                 size_t data_len, uint8_t out[16]);
int tac_md5(const uint8_t *data, size_t data_len, uint8_t out[16]);
int tac_random_bytes(uint8_t *out, size_t len);
int tac_constant_time_equal(const uint8_t *a, const uint8_t *b, size_t len);

#endif
