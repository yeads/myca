#include "app.h"
#include <stdlib.h>
#include <string.h>

/* Read-only migration of the original per-user .mca records. */
typedef struct {
    DWORD magic, version, cert_size;
    WCHAR container[96], name[NAME_CAP], domains[DNS_CAP];
} LegacyRecord;

static BOOL read_legacy(Profile *p, const WCHAR *path, const WCHAR *name, WCHAR *error)
{
    Buffer bytes = {0};
    LegacyRecord *r;
    BOOL ok = FALSE;
    if (!file_read(path, &bytes, error)) return FALSE;
    r = (LegacyRecord *)bytes.data;
    if (bytes.size < sizeof(*r) || r->magic != 0x4143594dU || r->version != 1 ||
        r->cert_size != bytes.size - sizeof(*r) || !wmemchr(r->name, 0, NAME_CAP) ||
        !wmemchr(r->domains, 0, DNS_CAP) || !wmemchr(r->container, 0, 96) || _wcsicmp(name, r->name)) {
        fail(error, L"Invalid legacy certificate record."); goto done;
    }
    wcscpy(p->name, r->name); wcscpy(p->container, r->container); wcscpy(p->domains, r->domains);
    p->cert = CertCreateCertificateContext(X509_ASN_ENCODING, bytes.data + sizeof(*r), r->cert_size);
    ok = p->cert != NULL || win_fail(error, L"Invalid legacy certificate.");
done:
    buffer_free(&bytes, FALSE);
    return ok;
}

BOOL document_open_legacy(Document *doc, const WCHAR *root_path, WCHAR *error)
{
    WCHAR folder[MAX_PATH], path[MAX_PATH], name[NAME_CAP];
    const WCHAR *slash = wcsrchr(root_path, L'\\');
    size_t prefix;
    WIN32_FIND_DATAW entry;
    HANDLE find = INVALID_HANDLE_VALUE, lock;
    BOOL ok = FALSE;
    if (!slash) return fail(error, L"Invalid legacy root path.");
    prefix = (size_t)(slash + 1 - root_path);
    if (prefix + NAME_CAP + 4 > MAX_PATH) return fail(error, L"The legacy data path is too long.");
    wmemcpy(folder, root_path, prefix);
    folder[prefix] = 0;
    swprintf(path, MAX_PATH, L"%lsstore.lock", folder);
    lock = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (lock == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND) {
        /* Remove only a lock created by this import, including after a crash. */
        lock = CreateFileW(path, GENERIC_READ | DELETE, 0, NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    }
    if (lock == INVALID_HANDLE_VALUE)
        return win_fail(error, L"Cannot lock the legacy store. Close the previous version of MyCA and check directory permissions.");
    if (!read_legacy(&doc->root, root_path, L"root", error)) goto done;
    swprintf(path, MAX_PATH, L"%ls*.mca", folder);
    find = FindFirstFileW(path, &entry);
    if (find == INVALID_HANDLE_VALUE) { win_fail(error, L"Cannot list the legacy records."); goto done; }
    do {
        size_t n = wcslen(entry.cFileName);
        Profile *site;
        if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY || !_wcsicmp(entry.cFileName, L"root.mca")) continue;
        if (n <= 4 || n - 4 >= NAME_CAP) { fail(error, L"Invalid legacy certificate filename."); goto done; }
        wmemcpy(name, entry.cFileName, n - 4); name[n - 4] = 0;
        if (!profile_name_valid(name) || document_find(doc, name)) { fail(error, L"Invalid legacy certificate name."); goto done; }
        site = calloc(1, sizeof(*site));
        if (!site) { fail(error, L"Out of memory."); goto done; }
        site->next = doc->sites;
        doc->sites = site;
        swprintf(path, MAX_PATH, L"%ls%ls", folder, entry.cFileName);
        if (!read_legacy(site, path, name, error)) goto done;
    } while (FindNextFileW(find, &entry));
    if (GetLastError() != ERROR_NO_MORE_FILES) { win_fail(error, L"Cannot read the remaining legacy records."); goto done; }
    ok = document_validate(doc, error);
done:
    if (find != INVALID_HANDLE_VALUE) FindClose(find);
    CloseHandle(lock);
    if (!ok) document_close(doc);
    return ok;
}
