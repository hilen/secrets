#if defined(_WIN32) && !defined(HILEN_SECRETS_WINDOWS)
#define HILEN_SECRETS_WINDOWS
#include <windows.h>
#include <wincred.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

static StoredValue *system_secret(const char *slot, int op, const char *value) {
    WCHAR name[256] = L"dev.hilen.Secret:";
    size_t prefix = wcslen(name);
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, slot, -1, name + prefix, 256 - prefix)) return NULL;
    if (op == 0) {
        PCREDENTIALW item;
        if (!CredReadW(name, CRED_TYPE_GENERIC, 0, &item))
            return GetLastError() == ERROR_NOT_FOUND ? stored_copy(NULL, 0) : NULL;
        StoredValue *result = stored_copy(item->CredentialBlob, item->CredentialBlobSize);
        if (result) result->found = true;
        CredFree(item);
        return result;
    }
    if (op == 1) {
        size_t size = strlen(value);
        if (size > CRED_MAX_CREDENTIAL_BLOB_SIZE) return NULL;
        CREDENTIALW item = {0};
        item.Type = CRED_TYPE_GENERIC;
        item.TargetName = name;
        item.CredentialBlob = (LPBYTE)value;
        item.CredentialBlobSize = (DWORD)size;
        item.Persist = CRED_PERSIST_LOCAL_MACHINE;
        if (!CredWriteW(&item, 0)) return NULL;
    } else if (!CredDeleteW(name, CRED_TYPE_GENERIC, 0) && GetLastError() != ERROR_NOT_FOUND) return NULL;
    return stored_new(0);
}
#endif
