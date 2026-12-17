#include "crypto.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <limits.h>

static int hmac(const char *digest, const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len, uint8_t *out,
                size_t out_len)
{
    if ((!key && key_len != 0) || (!data && data_len != 0) || !out) {
        return -1;
    }

    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) {
        return -1;
    }

    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx) {
        return -1;
    }

    char *digest_name = (char *)digest;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_end()
    };

    size_t actual_len = 0;
    int ok = EVP_MAC_init(ctx, key, key_len, params) == 1 &&
             (data_len == 0 || EVP_MAC_update(ctx, data, data_len) == 1) &&
             EVP_MAC_final(ctx, out, &actual_len, out_len) == 1 &&
             actual_len == out_len;
    EVP_MAC_CTX_free(ctx);
    return ok ? 0 : -1;
}

int tac_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, uint8_t out[32])
{
    return hmac("SHA256", key, key_len, data, data_len, out, 32);
}

int tac_hmac_md5(const uint8_t *key, size_t key_len, const uint8_t *data,
                 size_t data_len, uint8_t out[16])
{
    return hmac("MD5", key, key_len, data, data_len, out, 16);
}

int tac_md5(const uint8_t *data, size_t data_len, uint8_t out[16])
{
    if ((!data && data_len != 0) || !out) {
        return -1;
    }

    unsigned int actual_len = 0;
    if (EVP_Digest(data, data_len, out, &actual_len, EVP_md5(), NULL) != 1 ||
        actual_len != 16) {
        return -1;
    }
    return 0;
}

int tac_random_bytes(uint8_t *out, size_t len)
{
    if ((!out && len != 0) || len > INT_MAX) {
        return -1;
    }
    return len == 0 || RAND_bytes(out, (int)len) == 1 ? 0 : -1;
}

int tac_constant_time_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    if ((!a && len != 0) || (!b && len != 0)) {
        return 0;
    }
    return len == 0 || CRYPTO_memcmp(a, b, len) == 0;
}
