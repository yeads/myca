#include "app.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

BOOL fail(WCHAR *error, const WCHAR *message)
{
    if (error) { wcsncpy(error, message, ERR_CAP - 1); error[ERR_CAP - 1] = 0; }
    return FALSE;
}

BOOL win_fail(WCHAR *error, const WCHAR *message)
{
    DWORD code = GetLastError();
    WCHAR detail[256] = L"";
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, code, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), detail, 256, NULL);
    if (error) {
        _snwprintf(error, ERR_CAP - 1, L"%ls (0x%08lX) %ls", message, (unsigned long)code, detail);
        error[ERR_CAP - 1] = 0;
    }
    return FALSE;
}

void buffer_free(Buffer *buffer, BOOL secret)
{
    if (buffer->data) {
        if (secret) SecureZeroMemory(buffer->data, buffer->size);
        free(buffer->data);
    }
    buffer->data = NULL;
    buffer->size = 0;
}

BOOL file_read(const WCHAR *path, Buffer *out, WCHAR *error)
{
    HANDLE file;
    LARGE_INTEGER size;
    DWORD got = 0;
    BOOL ok = FALSE;
    memset(out, 0, sizeof(*out));
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return win_fail(error, L"Cannot open the file.");
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 16 * 1024 * 1024) {
        fail(error, L"The record is empty or exceeds 16 MiB."); goto done;
    }
    out->data = (BYTE *)malloc((size_t)size.QuadPart);
    if (!out->data) { fail(error, L"Out of memory."); goto done; }
    out->size = (DWORD)size.QuadPart;
    if (!ReadFile(file, out->data, out->size, &got, NULL) || got != out->size) {
        win_fail(error, L"Cannot read the file."); goto done;
    }
    ok = TRUE;
done:
    CloseHandle(file);
    if (!ok) buffer_free(out, FALSE);
    return ok;
}

BOOL random_hex(WCHAR *out, DWORD bytes, WCHAR *error)
{
    HCRYPTPROV prov = 0;
    BYTE random[32];
    static const WCHAR hex[] = L"0123456789abcdef";
    DWORD i;
    if (bytes > sizeof(random)) return fail(error, L"Invalid random number length.");
    if (!CryptAcquireContextW(&prov, NULL, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return win_fail(error, L"Cannot initialize the random number generator.");
    if (!CryptGenRandom(prov, bytes, random)) {
        win_fail(error, L"Cannot generate random bytes."); CryptReleaseContext(prov, 0); return FALSE;
    }
    CryptReleaseContext(prov, 0);
    for (i = 0; i < bytes; ++i) { out[2*i] = hex[random[i] >> 4]; out[2*i+1] = hex[random[i] & 15]; }
    out[2*bytes] = 0;
    SecureZeroMemory(random, sizeof(random));
    return TRUE;
}

BOOL file_write_new(const WCHAR *path, const Buffer *data, SECURITY_ATTRIBUTES *security, WCHAR *error)
{
    DWORD written = 0;
    BOOL ok;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, security, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return win_fail(error, L"Cannot create the export file.");
    ok = (!data->size || (WriteFile(file, data->data, data->size, &written, NULL) && written == data->size))
         && FlushFileBuffers(file);
    if (!ok) win_fail(error, L"Cannot write the export file.");
    CloseHandle(file);
    if (!ok) DeleteFileW(path);
    return ok;
}

BOOL file_stage(const WCHAR *path, const Buffer *data, WCHAR temp[MAX_PATH], WCHAR *error)
{
    WCHAR candidate[MAX_PATH];
    if (!sibling_path(path, candidate, error) || !file_write_new(candidate, data, NULL, error)) return FALSE;
    wcscpy(temp, candidate);
    return TRUE;
}

BOOL file_publish(const WCHAR *staged, const WCHAR *destination, BOOL exists, WCHAR *error)
{
    WCHAR backup[MAX_PATH];
    DWORD code;
    if (!exists)
        return MoveFileExW(staged, destination, MOVEFILE_WRITE_THROUGH) || win_fail(error, L"Cannot publish the file.");

    /* Preserve the destination DACL and streams. A backup keeps the original
       recoverable even if ReplaceFile fails after moving it aside. */
    if (!sibling_path(destination, backup, error)) return FALSE;
    if (ReplaceFileW(destination, staged, backup, 0, NULL, NULL)) {
        DeleteFileW(backup);
        return TRUE;
    }
    code = GetLastError();
    if (code == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 && !MoveFileExW(backup, destination, MOVEFILE_WRITE_THROUGH)) {
        if (error) swprintf(error, ERR_CAP, L"Cannot replace the file. The previous version is at %ls.", backup);
        return FALSE;
    }
    SetLastError(code);
    return win_fail(error, L"Cannot replace the file.");
}

BOOL pem_encode(const BYTE *data, DWORD size, const char *label, Buffer *out, WCHAR *error)
{
    DWORD count = 0;
    char *base64;
    int prefix;
    size_t total;
    memset(out, 0, sizeof(*out));
    if (!CryptBinaryToStringA(data, size, CRYPT_STRING_BASE64, NULL, &count))
        return win_fail(error, L"Cannot encode Base64 data.");
    base64 = (char *)malloc(count);
    if (!base64) return fail(error, L"Out of memory.");
    if (!CryptBinaryToStringA(data, size, CRYPT_STRING_BASE64, base64, &count)) {
        free(base64); return win_fail(error, L"Cannot encode Base64 data.");
    }
    total = strlen(base64) + 2 * strlen(label) + 64;
    out->data = (BYTE *)malloc(total);
    if (!out->data) { SecureZeroMemory(base64, count); free(base64); return fail(error, L"Out of memory."); }
    prefix = snprintf((char *)out->data, total, "-----BEGIN %s-----\r\n%s-----END %s-----\r\n", label, base64, label);
    out->size = (DWORD)prefix;
    SecureZeroMemory(base64, count);
    free(base64);
    return TRUE;
}

BOOL profile_name_valid(const WCHAR *name)
{
    size_t i, n = wcslen(name);
    /* Also avoid Windows device filenames (including CON.cer etc.). */
    static const WCHAR *reserved[] = { L"CON", L"PRN", L"AUX", L"NUL", L"ROOT" };
    if (n == 0 || n >= NAME_CAP) return FALSE;
    for (i = 0; i < n; ++i)
        if (!((name[i] >= L'a' && name[i] <= L'z') || (name[i] >= L'A' && name[i] <= L'Z') ||
              (name[i] >= L'0' && name[i] <= L'9') || name[i] == L'-' || name[i] == L'_')) return FALSE;
    for (i = 0; i < sizeof(reserved)/sizeof(reserved[0]); ++i)
        if (_wcsicmp(name, reserved[i]) == 0) return FALSE;
    if (n == 4 && (!_wcsnicmp(name, L"COM", 3) || !_wcsnicmp(name, L"LPT", 3)) && name[3] >= L'0' && name[3] <= L'9') return FALSE;
    return TRUE;
}

DWORD parse_ip_address(const WCHAR *name, BYTE address[16])
{
    if (InetPtonW(AF_INET, name, address) == 1) return 4;
    if (InetPtonW(AF_INET6, name, address) == 1) return 16;
    return 0;
}

static BOOL dns_valid(const WCHAR *name)
{
    const WCHAR *p = name, *label;
    BYTE ip[16];
    size_t n = wcslen(name);
    if (!n || n > 253) return FALSE;
    if (parse_ip_address(name, ip)) return TRUE;
    if (p[0] == L'*' && p[1] == L'.') { p += 2; if (!wcschr(p, L'.')) return FALSE; }
    label = p;
    for (;;) {
        WCHAR c = *p;
        if (!c || c == L'.') {
            if (p == label || p - label > 63 || label[0] == L'-' || p[-1] == L'-') return FALSE;
            if (!c) break;
            label = p + 1;
        } else if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-')) return FALSE;
        ++p;
    }
    return TRUE;
}

BOOL domains_parse(const WCHAR *text, WCHAR names[MAX_SANS][254], DWORD *count, WCHAR *canonical, WCHAR *error)
{
    const WCHAR *p = text;
    DWORD n = 0, i;
    if (canonical) canonical[0] = 0;
    while (*p) {
        WCHAR item[254];
        size_t length = 0;
        BOOL duplicate = FALSE;
        while (*p && (iswspace(*p) || *p == L',' || *p == L';')) ++p;
        if (!*p) break;
        while (*p && !iswspace(*p) && *p != L',' && *p != L';') {
            if (length >= 253) return fail(error, L"A domain name may contain up to 253 characters.");
            item[length++] = (WCHAR)towlower(*p++);
        }
        item[length] = 0;
        if (!dns_valid(item)) return fail(error, L"Enter a valid DNS name or IP address. Use *.example.com for a wildcard and Punycode for international names.");
        for (i = 0; i < n; ++i) if (!wcscmp(names[i], item)) duplicate = TRUE;
        if (duplicate) continue;
        if (n == MAX_SANS) return fail(error, L"Each certificate supports up to 32 DNS names or IP addresses.");
        wcscpy(names[n++], item);
        if (canonical) { if (canonical[0]) wcscat(canonical, L"; "); wcscat(canonical, item); }
    }
    if (!n) return fail(error, L"Enter at least one domain name or IP address.");
    *count = n;
    return TRUE;
}

BOOL sibling_path(const WCHAR *path, WCHAR out[MAX_PATH], WCHAR *error)
{
    WCHAR random[17];
    const WCHAR *slash = wcsrchr(path, L'\\');
    size_t prefix = slash ? (size_t)(slash - path + 1) : 0;
    if (prefix + 26 >= MAX_PATH) return fail(error, L"The directory path is too long.");
    if (!random_hex(random, 8, error)) return FALSE;
    wmemcpy(out, path, prefix);
    swprintf(out + prefix, MAX_PATH - prefix, L"MyCA-%ls.tmp", random);
    return TRUE;
}

HANDLE file_guard(const WCHAR *path, WCHAR *error)
{
    WCHAR lock[MAX_PATH];
    HANDLE file;
    if (wcslen(path) + 5 >= MAX_PATH) { fail(error, L"The file path is too long."); return INVALID_HANDLE_VALUE; }
    swprintf(lock, MAX_PATH, L"%ls.lock", path);
    file = CreateFileW(lock, GENERIC_WRITE | DELETE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (file == INVALID_HANDLE_VALUE) win_fail(error, L"Cannot reserve the destination for writing.");
    return file;
}
