#if defined(__APPLE__) && !defined(HILEN_SECRETS_APPLE)
#define HILEN_SECRETS_APPLE
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
__asm__(".linker_option \"-framework\", \"Security\"");
__asm__(".linker_option \"-framework\", \"CoreFoundation\"");

static StoredValue *system_secret(const char *slot, int op, const char *value) {
    CFStringRef name = CFStringCreateWithCString(NULL, slot, kCFStringEncodingUTF8);
    if (!name) return NULL;
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, name);
    CFDictionarySetValue(query, kSecAttrAccount, CFSTR("dev.hilen.Secret"));
    CFRelease(name);
    StoredValue *result = NULL;
    if (op == 0) {
        CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
        CFTypeRef data = NULL;
        OSStatus status = SecItemCopyMatching(query, &data);
        if (status == errSecItemNotFound) result = stored_copy(NULL, 0);
        if (status == errSecSuccess) {
            result = stored_copy(CFDataGetBytePtr(data), CFDataGetLength(data));
            if (result) result->found = true;
            CFRelease(data);
        }
    } else if (op == 1) {
        CFDataRef data = CFDataCreate(NULL, (const UInt8 *)value, strlen(value));
        CFMutableDictionaryRef update = CFDictionaryCreateMutable(NULL, 0,
            &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(update, kSecValueData, data);
        OSStatus status = SecItemUpdate(query, update);
        if (status == errSecItemNotFound) {
            CFDictionarySetValue(query, kSecValueData, data);
            CFDictionarySetValue(query, kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
            status = SecItemAdd(query, NULL);
        }
        if (status == errSecSuccess) result = stored_new(0);
        CFRelease(data);
        CFRelease(update);
    } else {
        OSStatus status = SecItemDelete(query);
        if (status == errSecSuccess || status == errSecItemNotFound) result = stored_new(0);
    }
    CFRelease(query);
    return result;
}
#endif
