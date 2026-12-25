#ifndef HILEN_SECRETS_H
#define HILEN_SECRETS_H
#include "secrets_system.h"
#include <sodium.h>
#include <stdio.h>
#ifndef _WIN32
#include <unistd.h>
#include <fcntl.h>
#endif

static void stored_free(StoredValue *v) {
    sodium_memzero(v->data, v->size);
    free(v->data);
    free(v);
}

static const unsigned char *stored_bytes(StoredValue *v, size_t *count) {
    *count = v->size;
    return v->data;
}

static bool stored_found(StoredValue *v) { return v->found; }

static StoredValue *open_aes_gcm(const unsigned char *key, size_t key_size,
                                 const unsigned char *nonce, size_t nonce_size,
                                 const unsigned char *input, size_t size) {
    const size_t tag = crypto_aead_aes256gcm_ABYTES;
    if (key_size != crypto_aead_aes256gcm_KEYBYTES || nonce_size != crypto_aead_aes256gcm_NPUBBYTES ||
        size < tag || sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) return NULL;
    StoredValue *value = stored_new(size - tag);
    if (!value) return NULL;
    if (crypto_aead_aes256gcm_decrypt(value->data, NULL, NULL, input, size, NULL, 0, nonce, key) == 0)
        return value;
    stored_free(value);
    return NULL;
}

static StoredValue *sealed_value(const char *slot, const unsigned char *key, size_t length,
                                 const unsigned char *input, size_t size, bool seal) {
    const size_t nonce = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    const size_t extra = nonce + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (sodium_init() < 0 || length != crypto_aead_xchacha20poly1305_ietf_KEYBYTES ||
        size > SIZE_MAX - extra || (!seal && size < extra)) return NULL;
    StoredValue *v = stored_new(seal ? size + extra : size - extra);
    if (!v) return NULL;
    const unsigned char *label = (const unsigned char *)slot;
    int status;
    if (seal) {
        randombytes_buf(v->data, nonce);
        status = crypto_aead_xchacha20poly1305_ietf_encrypt(v->data + nonce, NULL,
            input, size, label, strlen(slot), NULL, v->data, key);
    } else {
        status = crypto_aead_xchacha20poly1305_ietf_decrypt(v->data, NULL, NULL,
            input + nonce, size - nonce, label, strlen(slot), input, key);
    }
    if (!status) return v;
    stored_free(v);
    return NULL;
}

static bool save_sealed(const char *path, StoredValue *value) {
    size_t n = strlen(path);
    if (n > SIZE_MAX - 34) return false;
    char *temp = malloc(n + 34);
    if (!temp) return false;
    memcpy(temp, path, n);
    temp[n] = '.';
    unsigned char suffix[16];
    randombytes_buf(suffix, sizeof suffix);
    sodium_bin2hex(temp + n + 1, 33, suffix, sizeof suffix);
#ifdef _WIN32
    FILE *file = fopen(temp, "wbx");
#else
    int fd = open(temp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    FILE *file = fd < 0 ? NULL : fdopen(fd, "wb");
    if (fd >= 0 && !file) {
        close(fd);
        remove(temp);
    }
#endif
    bool ok = false;
    if (file) {
        ok = fwrite(value->data, 1, value->size, file) == value->size;
        if (fclose(file)) ok = false;
#ifdef _WIN32
        if (ok) ok = MoveFileExA(temp, path, MOVEFILE_REPLACE_EXISTING) != 0;
#else
        if (ok) ok = rename(temp, path) == 0;
#endif
        if (!ok) remove(temp);
    }
    free(temp);
    return ok;
}
#endif
