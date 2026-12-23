#if defined(__linux__) && !defined(HILEN_SECRETS_LINUX)
#define HILEN_SECRETS_LINUX
#include <dlfcn.h>

static StoredValue *system_secret(const char *slot, int op, const char *value) {
    void *lib = dlopen("libsecret-1.so.0", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!lib) return NULL;
    void *(*schema_new)(const char *, int, ...) = dlsym(lib, "secret_schema_new");
    void (*schema_free)(void *) = dlsym(lib, "secret_schema_unref");
    char *(*lookup)(void *, void *, void **, ...) = dlsym(lib, "secret_password_lookup_sync");
    int (*store)(void *, const char *, const char *, const char *, void *, void **, ...) =
        dlsym(lib, "secret_password_store_sync");
    int (*clear)(void *, void *, void **, ...) = dlsym(lib, "secret_password_clear_sync");
    void (*release)(char *) = dlsym(lib, "secret_password_free");
    void (*error_free)(void *) = dlsym(lib, "g_error_free");
    StoredValue *result = NULL;
    if (schema_new && schema_free && lookup && store && clear && release && error_free) {
        void *schema = schema_new("dev.hilen.Secret", 0, "slot", 0, NULL);
        if (schema) {
            void *error = NULL;
            if (op == 0) {
                char *text = lookup(schema, NULL, &error, "slot", slot, NULL);
                if (!error) result = stored_copy(text, text ? strlen(text) : 0);
                if (text) release(text);
            } else if (op == 1) {
                if (store(schema, NULL, slot, value, NULL, &error, "slot", slot, NULL))
                    result = stored_new(0);
            } else {
                clear(schema, NULL, &error, "slot", slot, NULL);
                if (!error) result = stored_new(0);
            }
            if (error) error_free(error);
            schema_free(schema);
        }
    }
    dlclose(lib);
    return result;
}
#endif
