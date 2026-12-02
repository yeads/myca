#include "app.h"
#include <aclapi.h>
#include <sddl.h>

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

/* A pending pair is kept beside its destinations so each publish is a same-volume
   rename. Never read or clean up transaction files in another user's directory. */
typedef struct {
    WCHAR dir[MAX_PATH], cert[MAX_PATH], key[MAX_PATH], old_cert[MAX_PATH], old_key[MAX_PATH];
    WCHAR create[MAX_PATH], replace[MAX_PATH], undo[MAX_PATH], new_cert[MAX_PATH], tag[MAX_PATH];
    HANDLE handle;
} ExportTransaction;

static BOOL private_security(SECURITY_ATTRIBUTES *sa, WCHAR *error)
{
    HANDLE token;
    union { TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } info;
    DWORD size;
    WCHAR *sid = NULL, sddl[512];
    BOOL ok = FALSE;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return win_fail(error, L"Cannot identify the exporting user.");
    if (GetTokenInformation(token, TokenUser, &info, sizeof(info), &size) &&
        ConvertSidToStringSidW(info.user.User.Sid, &sid)) {
        swprintf(sddl, 512, L"O:%lsD:P(A;OICI;FA;;;%ls)", sid, sid);
        ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                                  &sa->lpSecurityDescriptor, NULL);
    }
    if (!ok) win_fail(error, L"Cannot restrict access to the private key.");
    LocalFree(sid);
    CloseHandle(token);
    return ok;
}

static BOOL private_directory(HANDLE dir, SECURITY_ATTRIBUTES *sa, WCHAR *error)
{
    PSID expected = NULL, owner = NULL;
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision, status;
    BOOL unused, ok;
    FILE_ATTRIBUTE_TAG_INFO attributes;
    ACCESS_ALLOWED_ACE *ace = NULL;
    if (!GetFileInformationByHandleEx(dir, FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
        !(attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        return fail(error, L"The export transaction path must be a regular directory.");
    status = GetSecurityInfo(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                             &owner, NULL, &acl, NULL, &descriptor);
    ok = status == ERROR_SUCCESS && owner && acl && acl->AceCount == 1 &&
         GetSecurityDescriptorOwner(sa->lpSecurityDescriptor, &expected, &unused) && EqualSid(owner, expected) &&
         GetSecurityDescriptorControl(descriptor, &control, &revision) && (control & SE_DACL_PROTECTED) &&
         GetAce(acl, 0, (void **)&ace) && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
         ace->Header.AceFlags == (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) &&
         ace->Mask == FILE_ALL_ACCESS && EqualSid(&ace->SidStart, expected);
    LocalFree(descriptor);
    if (!ok) return fail(error, L"Private key export requires a private transaction directory on a filesystem supporting Windows permissions.");
    return TRUE;
}

static BOOL identify_transaction(const ExportTransaction *tx, SECURITY_ATTRIBUTES *sa, WCHAR *error)
{
    union { FILE_ID_BOTH_DIR_INFO entry; BYTE bytes[4096]; } entries;
    FILE_INFO_BY_HANDLE_CLASS query = FileIdBothDirectoryRestartInfo;
    Buffer empty = {0};
    DWORD attributes = GetFileAttributesW(tx->tag);
    if (attributes != INVALID_FILE_ATTRIBUTES)
        return !(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
               fail(error, L"The export transaction marker is invalid.");
    if (GetLastError() != ERROR_FILE_NOT_FOUND) return win_fail(error, L"Cannot inspect the export transaction marker.");
    while (GetFileInformationByHandleEx(tx->handle, query, &entries, sizeof(entries))) {
        FILE_ID_BOTH_DIR_INFO *entry = &entries.entry;
        do {
            if (!((entry->FileNameLength == sizeof(WCHAR) && entry->FileName[0] == L'.') ||
                  (entry->FileNameLength == 2 * sizeof(WCHAR) && !wmemcmp(entry->FileName, L"..", 2))))
                return fail(error, L"The export transaction directory already contains unrelated files.");
            if (!entry->NextEntryOffset) break;
            entry = (FILE_ID_BOTH_DIR_INFO *)((BYTE *)entry + entry->NextEntryOffset);
        } while (TRUE);
        query = FileIdBothDirectoryInfo;
    }
    if (GetLastError() != ERROR_NO_MORE_FILES && GetLastError() != ERROR_FILE_NOT_FOUND)
        return win_fail(error, L"Cannot inspect the export transaction directory.");
    return file_write_new(tx->tag, &empty, sa, error);
}

/* Acquire DELETE only after publication. Verify the directory under the new
   handle before removing it in case the name changed during the handoff. */
static BOOL remove_transaction_directory(ExportTransaction *tx, WCHAR *error)
{
    const DWORD flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    FILE_DISPOSITION_INFO dispose = {TRUE};
    BY_HANDLE_FILE_INFORMATION before, after;
    HANDLE cleanup;
    BOOL ok;
    if (!GetFileInformationByHandle(tx->handle, &before))
        return win_fail(error, L"Cannot identify the export transaction directory.");
    CloseHandle(tx->handle);
    tx->handle = INVALID_HANDLE_VALUE;
    cleanup = CreateFileW(tx->dir, FILE_READ_ATTRIBUTES | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          NULL, OPEN_EXISTING, flags, NULL);
    if (cleanup == INVALID_HANDLE_VALUE) return win_fail(error, L"Cannot open the export transaction directory for removal.");
    if (!GetFileInformationByHandle(cleanup, &after))
        ok = win_fail(error, L"Cannot identify the export transaction directory.");
    else if (before.dwVolumeSerialNumber != after.dwVolumeSerialNumber ||
             before.nFileIndexHigh != after.nFileIndexHigh || before.nFileIndexLow != after.nFileIndexLow)
        ok = fail(error, L"The export transaction directory changed during cleanup.");
    else
        ok = SetFileInformationByHandle(cleanup, FileDispositionInfo, &dispose, sizeof(dispose)) ||
             win_fail(error, L"Cannot remove the export transaction directory.");
    CloseHandle(cleanup);
    return ok;
}

static BOOL open_transaction(ExportTransaction *tx, const WCHAR *crt, SECURITY_ATTRIBUTES *sa, WCHAR *error)
{
    BOOL created;
    if (wcslen(crt) + wcslen(L".myca-export\\old.cert") - 4 >= MAX_PATH)
        return fail(error, L"The export transaction path is too long.");
    wcscpy(tx->dir, crt);
    wcscpy(tx->dir + wcslen(crt) - 4, L".myca-export");
    swprintf(tx->cert, MAX_PATH, L"%ls\\cert", tx->dir);
    swprintf(tx->key, MAX_PATH, L"%ls\\key", tx->dir);
    swprintf(tx->old_cert, MAX_PATH, L"%ls\\old.cert", tx->dir);
    swprintf(tx->old_key, MAX_PATH, L"%ls\\old.key", tx->dir);
    swprintf(tx->create, MAX_PATH, L"%ls\\create", tx->dir);
    swprintf(tx->replace, MAX_PATH, L"%ls\\replace", tx->dir);
    swprintf(tx->tag, MAX_PATH, L"%ls\\MyCA-v1", tx->dir);
    swprintf(tx->undo, MAX_PATH, L"%ls\\undo", tx->dir);
    swprintf(tx->new_cert, MAX_PATH, L"%ls\\new.cert", tx->dir);
    created = CreateDirectoryW(tx->dir, sa);
    if (!created && GetLastError() != ERROR_ALREADY_EXISTS)
        return win_fail(error, L"Cannot create the private export transaction directory.");
    tx->handle = CreateFileW(tx->dir, READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (tx->handle == INVALID_HANDLE_VALUE) return win_fail(error, L"Cannot open the export transaction directory.");
    if (!private_directory(tx->handle, sa, error)) {
        if (created) remove_transaction_directory(tx, NULL);
        return FALSE;
    }
    return identify_transaction(tx, sa, error);
}

static BOOL regular_file(const WCHAR *path, BOOL *exists, WCHAR *error)
{
    DWORD attributes = GetFileAttributesW(path);
    *exists = attributes != INVALID_FILE_ATTRIBUTES;
    if (!*exists && GetLastError() != ERROR_FILE_NOT_FOUND)
        return win_fail(error, L"Cannot inspect an export file.");
    if (*exists && (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        return fail(error, L"Export destinations and staged files must be regular files.");
    return TRUE;
}

static BOOL discard_file(const WCHAR *path, WCHAR *error)
{
    if (DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND) return TRUE;
    return win_fail(error, L"Cannot clean up the export transaction.");
}

static BOOL clear_staging(const ExportTransaction *tx, WCHAR *error)
{
    return discard_file(tx->key, error) && discard_file(tx->cert, error) &&
           discard_file(tx->old_key, error) && discard_file(tx->old_cert, error) && discard_file(tx->new_cert, error);
}

/* A consumed staging name records a completed rename. ReplaceFile also saves
   the destination DACL and leaves a known backup after partial Win32 errors. */
static BOOL publish(const WCHAR *stage, const WCHAR *dest, const WCHAR *backup, BOOL replace, WCHAR *error)
{
    BOOL staged, exists, saved;
    if (!regular_file(stage, &staged, error) || !regular_file(dest, &exists, error) ||
        !regular_file(backup, &saved, error)) return FALSE;
    if (!staged) return exists || fail(error, L"A published export file is missing.");
    if (saved) {
        if (exists || !MoveFileExW(backup, dest, MOVEFILE_WRITE_THROUGH))
            return fail(error, L"Cannot restore the previous export file before retrying replacement.");
        exists = TRUE;
    }
    if (exists && replace) {
        if (ReplaceFileW(dest, stage, backup, 0, NULL, NULL)) return TRUE;
        return win_fail(error, L"Cannot replace the export file.");
    }
    if (MoveFileExW(stage, dest, MOVEFILE_WRITE_THROUGH)) return TRUE;
    return win_fail(error, L"Cannot publish the export file.");
}

/* Rename the open file without releasing exclusive access to its contents. */
static BOOL rename_open(HANDLE file, const WCHAR *dest, WCHAR *error)
{
    union { FILE_RENAME_INFO info; BYTE bytes[sizeof(FILE_RENAME_INFO) + MAX_PATH * sizeof(WCHAR)]; } rename = {0};
    DWORD length;
    WCHAR full[MAX_PATH];
    length = GetFullPathNameW(dest, MAX_PATH, full, NULL);
    if (!length || length >= MAX_PATH) return fail(error, L"The export path is too long.");
    rename.info.ReplaceIfExists = FALSE;
    rename.info.RootDirectory = NULL;
    rename.info.FileNameLength = length * sizeof(WCHAR);
    memcpy(rename.info.FileName, full, (length + 1) * sizeof(WCHAR));
    if (SetFileInformationByHandle(file, FileRenameInfo, &rename, sizeof(rename))) return TRUE;
    return win_fail(error, L"Cannot rename the export file.");
}

/* Keep the authenticated certificate bytes private until publication. Only an
   empty file takes its default DACL from the export folder. */
static BOOL prepare_public_cert(const WCHAR *crt, const ExportTransaction *tx, WCHAR *error)
{
    WCHAR path[MAX_PATH];
    HANDLE file;
    BOOL ok;
    if (!sibling_path(crt, path, error)) return FALSE;
    file = CreateFileW(path, GENERIC_WRITE | DELETE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return win_fail(error, L"Cannot prepare the public certificate.");
    ok = rename_open(file, tx->cert, error);
    if (!ok) {
        FILE_DISPOSITION_INFO dispose = {TRUE};
        SetFileInformationByHandle(file, FileDispositionInfo, &dispose, sizeof(dispose));
    }
    CloseHandle(file);
    return ok;
}

static BOOL publish_new_cert(const ExportTransaction *tx, const WCHAR *crt, WCHAR *error)
{
    HANDLE file;
    Buffer cert = {0};
    BOOL ok = FALSE, staged, exists;
    DWORD written;
    if (!regular_file(tx->cert, &staged, error) || !regular_file(crt, &exists, error)) return FALSE;
    if (!staged) return exists || fail(error, L"The published certificate is missing.");
    if (!file_read(tx->new_cert, &cert, error)) return FALSE;
    file = CreateFileW(tx->cert, GENERIC_WRITE | DELETE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) win_fail(error, L"Cannot open the staged certificate.");
    else {
        if (!WriteFile(file, cert.data, cert.size, &written, NULL) || written != cert.size ||
            !SetEndOfFile(file) || !FlushFileBuffers(file)) win_fail(error, L"Cannot write the public certificate.");
        else ok = rename_open(file, crt, error);
        CloseHandle(file);
    }
    buffer_free(&cert, FALSE);
    return ok;
}

static BOOL restore_backup(const WCHAR *backup, const WCHAR *dest, WCHAR *error)
{
    BOOL exists;
    if (!regular_file(backup, &exists, error)) return FALSE;
    if (!exists || MoveFileExW(backup, dest, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return TRUE;
    return win_fail(error, L"Cannot restore a previous export file.");
}

/* The undo marker makes each restoration retryable if the process stops during
   rollback. An absent backup then means the old name has already been restored. */
static BOOL undo_pair(const ExportTransaction *tx, const WCHAR *crt, const WCHAR *key, WCHAR *error)
{
    BOOL new_cert, staged;
    if (!restore_backup(tx->old_key, key, error) || !regular_file(tx->new_cert, &new_cert, error) ||
        !regular_file(tx->cert, &staged, error)) return FALSE;
    if (new_cert && !staged && !discard_file(crt, error)) return FALSE;
    return restore_backup(tx->old_cert, crt, error) && discard_file(tx->undo, error);
}

static BOOL finish_pair(const ExportTransaction *tx, const WCHAR *crt, const WCHAR *key,
                        BOOL replace, BOOL *pending, WCHAR *error)
{
    const WCHAR *marker = replace ? tx->replace : tx->create;
    BOOL new_cert, staged_key;
    if (!regular_file(tx->new_cert, &new_cert, error) || !regular_file(tx->key, &staged_key, error)) return FALSE;
    if (!staged_key) {
        BOOL has_cert, has_key;
        if (!regular_file(crt, &has_cert, error) || !regular_file(key, &has_key, error)) return FALSE;
        if (!has_cert || !has_key) return fail(error, L"A published export file is missing.");
        if (!discard_file(marker, error)) return FALSE;
        *pending = FALSE;
        return TRUE;
    }
    if ((new_cert ? publish_new_cert(tx, crt, error) : publish(tx->cert, crt, tx->old_cert, replace, error)) &&
        publish(tx->key, key, tx->old_key, replace, error)) {
        if (!discard_file(marker, error)) return FALSE;
        *pending = FALSE;
        return TRUE;
    }
    if (MoveFileExW(marker, tx->undo, MOVEFILE_WRITE_THROUGH) && undo_pair(tx, crt, key, error))
        *pending = FALSE;
    return FALSE;
}

static BOOL export_pair(const Profile *p, const WCHAR *crt, const WCHAR *key, const Buffer *cert,
                        BOOL replace, WCHAR *error)
{
    SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, FALSE};
    ExportTransaction tx = {0};
    Buffer secret = {0}, marker = {0};
    BOOL create_pending, replace_pending, undo_pending, has_cert, has_key;
    BOOL pending = TRUE, ok = FALSE;
    tx.handle = INVALID_HANDLE_VALUE;
    if (!private_security(&sa, error) || !open_transaction(&tx, crt, &sa, error)) goto done;
    if (!regular_file(tx.create, &create_pending, error) || !regular_file(tx.replace, &replace_pending, error)) goto done;
    if (!regular_file(tx.undo, &undo_pending, error)) goto done;
    if (create_pending + replace_pending + undo_pending > 1) { fail(error, L"The export transaction is invalid."); goto done; }
    if (undo_pending && !undo_pair(&tx, crt, key, error)) goto done;
    if ((create_pending || replace_pending) && !finish_pair(&tx, crt, key, replace_pending, &pending, error)) goto done;
    pending = FALSE;
    if (!clear_staging(&tx, error) || !regular_file(crt, &has_cert, error) ||
        !regular_file(key, &has_key, error)) goto done;
    if ((has_cert || has_key) && !replace) { fail(error, L"An export file already exists."); goto done; }

    if (has_cert) {
        if (!file_write_new(tx.cert, cert, &sa, error)) goto done;
    } else if (!file_write_new(tx.new_cert, cert, &sa, error) || !prepare_public_cert(crt, &tx, error)) goto done;
    if (!crypto_private_pem(p->container, &secret, error) || !file_write_new(tx.key, &secret, &sa, error)) goto done;
    if (!file_write_new(replace ? tx.replace : tx.create, &marker, &sa, error)) goto done;
    pending = TRUE;
    if (!finish_pair(&tx, crt, key, replace, &pending, error)) goto done;
    pending = FALSE;
    ok = TRUE;
done:
    if (!pending && (!clear_staging(&tx, ok ? error : NULL) || !discard_file(tx.tag, ok ? error : NULL) ||
        !remove_transaction_directory(&tx, ok ? error : NULL))) {
        ok = FALSE;
    }
    if (tx.handle != INVALID_HANDLE_VALUE) CloseHandle(tx.handle);
    buffer_free(&secret, TRUE);
    LocalFree(sa.lpSecurityDescriptor);
    return ok;
}

BOOL export_pem(const Profile *p, const WCHAR *folder, BOOL replace, WCHAR *error)
{
    WCHAR crt[MAX_PATH], key[MAX_PATH], staged[MAX_PATH] = L"";
    Buffer cert = {0};
    HANDLE guard;
    BOOL ok = FALSE;
    if (!export_paths(p, folder, crt, key, error)) return FALSE;
    guard = file_guard(crt, error);
    if (guard == INVALID_HANDLE_VALUE) return FALSE;
    if (!pem_encode(p->cert->pbCertEncoded, p->cert->cbCertEncoded, "CERTIFICATE", &cert, error)) goto done;
    if (key[0]) {
        ok = export_pair(p, crt, key, &cert, replace, error);
    } else if (file_stage(crt, &cert, staged, error)) {
        BOOL exists;
        ok = regular_file(crt, &exists, error) && file_publish(staged, crt, replace && exists, error);
        if (!ok) DeleteFileW(staged);
    }
done:
    buffer_free(&cert, FALSE);
    CloseHandle(guard);
    return ok;
}
