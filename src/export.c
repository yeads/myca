#include "app.h"

BOOL export_paths(const Profile *p, const WCHAR *folder, WCHAR crt[MAX_PATH], WCHAR key[MAX_PATH], WCHAR *error)
{
    size_t length = wcslen(folder);
    const WCHAR *sep = length && folder[length - 1] == L'\\' ? L"" : L"\\";
    if (!length || length + wcslen(sep) + wcslen(p->name) + 4 >= MAX_PATH)
        return fail(error, L"The export path is too long.");
    swprintf(crt, MAX_PATH, L"%ls%ls%ls.crt", folder, sep, p->name);
    key[0] = 0;
    if (wcscmp(p->name, L"root")) swprintf(key, MAX_PATH, L"%ls%ls%ls.key", folder, sep, p->name);
    return TRUE;
}

BOOL export_pem(const Profile *p, const WCHAR *folder, BOOL replace, WCHAR *error)
{
    WCHAR crt[MAX_PATH], key[MAX_PATH], staged_crt[MAX_PATH] = L"", staged_key[MAX_PATH] = L"", backup[MAX_PATH] = L"";
    Buffer cert = {0}, secret = {0};
    HANDLE guard;
    BOOL ok = FALSE, backed_up = FALSE;
    DWORD flags = MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!export_paths(p, folder, crt, key, error)) return FALSE;
    guard = file_guard(crt, error);
    if (guard == INVALID_HANDLE_VALUE) return FALSE;
    if (!pem_encode(p->cert->pbCertEncoded, p->cert->cbCertEncoded, "CERTIFICATE", &cert, error) ||
        !file_stage(crt, &cert, staged_crt, error)) goto done;
    if (key[0]) {
        DWORD attributes = GetFileAttributesW(key);
        if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            fail(error, L"The key destination must be a regular file."); goto done;
        }
        if (!crypto_private_pem(p->container, &secret, error) || !file_stage(key, &secret, staged_key, error)) goto done;
        /* Retain the old key until the matching certificate has been published. */
        if (replace && attributes != INVALID_FILE_ATTRIBUTES) {
            if (!sibling_path(key, backup, error)) goto done;
            if (!MoveFileExW(key, backup, MOVEFILE_WRITE_THROUGH)) { win_fail(error, L"Cannot replace the existing key."); goto done; }
            backed_up = TRUE;
        }
        if (!MoveFileExW(staged_key, key, MOVEFILE_WRITE_THROUGH)) { win_fail(error, L"Cannot export the private key."); goto restore; }
        staged_key[0] = 0;
    }
    if (!MoveFileExW(staged_crt, crt, flags)) {
        win_fail(error, L"Cannot export the certificate.");
        if (key[0] && !backed_up && !DeleteFileW(key))
            win_fail(error, L"Export failed and the newly written key could not be removed.");
        goto restore;
    }
    staged_crt[0] = 0;
    if (backed_up && !DeleteFileW(backup)) { win_fail(error, L"The export succeeded, but the previous key backup could not be removed."); goto done; }
    ok = TRUE;
    goto done;
restore:
    if (backed_up && !MoveFileExW(backup, key, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        swprintf(error, ERR_CAP, L"Could not restore the previous private key. Its backup is at %ls.", backup);
done:
    if (staged_crt[0]) DeleteFileW(staged_crt);
    if (staged_key[0]) DeleteFileW(staged_key);
    buffer_free(&cert, FALSE);
    buffer_free(&secret, TRUE);
    CloseHandle(guard);
    return ok;
}
