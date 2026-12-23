#ifndef HILEN_SECRETS_SYSTEM_H
#define HILEN_SECRETS_SYSTEM_H
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct StoredValue {
    unsigned char *data;
    size_t size;
    bool found;
} StoredValue;

static StoredValue *stored_new(size_t size) {
    StoredValue *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->data = malloc(size ? size : 1);
    if (!v->data) {
        free(v);
        return NULL;
    }
    v->size = size;
    v->found = true;
    return v;
}

static StoredValue *stored_copy(const void *src, size_t size) {
    StoredValue *v = stored_new(size);
    if (v) {
        v->found = src != NULL;
        if (size) memcpy(v->data, src, size);
    }
    return v;
}

#if defined(__linux__)
#include "secrets_linux.h"
#elif defined(__APPLE__)
#include "secrets_apple.h"
#elif defined(_WIN32)
#include "secrets_windows.h"
#else
static StoredValue *system_secret(const char *slot, int op, const char *value) { return NULL; }
#endif
#endif
