#include "app.h"
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { fwprintf(stderr, L"FAIL at line %d: %hs\n%ls\n", __LINE__, #test, error); goto done; } } while (0)

static ULONGLONG ticks(FILETIME time)
{
    ULARGE_INTEGER value;
    value.LowPart = time.dwLowDateTime; value.HighPart = time.dwHighDateTime;
    return value.QuadPart;
}

static BOOL equal_cert(PCCERT_CONTEXT a, PCCERT_CONTEXT b)
{
    return a && b && a->cbCertEncoded == b->cbCertEncoded && !memcmp(a->pbCertEncoded, b->pbCertEncoded, a->cbCertEncoded);
}

static BOOL save_with_explicit_acl(Document *doc, WCHAR *path, WCHAR *error)
{
    WCHAR volume[MAX_PATH];
    DWORD flags;
    PSECURITY_DESCRIPTOR before = NULL, after = NULL;
    PACL original, saved;
    BOOL ok = FALSE, present, defaulted;
    DWORD i;
    if (!GetVolumePathNameW(path, volume, MAX_PATH) ||
        !GetVolumeInformationW(volume, NULL, 0, NULL, NULL, &flags, NULL, 0)) return FALSE;
    if (!(flags & FILE_PERSISTENT_ACLS)) return document_save(doc, path, error);

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FR;;;SY)(A;;FA;;;BA)",
            SDDL_REVISION_1, &before, NULL) ||
        !GetSecurityDescriptorDacl(before, &present, &original, &defaulted) ||
        !SetFileSecurityW(path, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, before) ||
        !document_save(doc, path, error)) goto done;
    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, &saved, NULL, &after) != ERROR_SUCCESS || !saved || saved->AceCount != original->AceCount)
        goto done;
    for (i = 0; i < original->AceCount; ++i) {
        void *expected, *actual;
        if (!GetAce(original, i, &expected) || !GetAce(saved, i, &actual) ||
            ((ACE_HEADER *)expected)->AceSize != ((ACE_HEADER *)actual)->AceSize ||
            memcmp(expected, actual, ((ACE_HEADER *)expected)->AceSize)) goto done;
    }
    ok = TRUE;
done:
    LocalFree(after);
    LocalFree(before);
    return ok;
}

/* Recreate the state left by termination after the certificate rename. The
   retry requests no overwrite, so only replay of the marker can repair the key. */
static BOOL recover_interrupted_export(Profile *p, const WCHAR *folder, WCHAR *error)
{
    WCHAR crt[MAX_PATH], key[MAX_PATH], txn[MAX_PATH], staged[MAX_PATH], backup[MAX_PATH], marker[MAX_PATH];
    WCHAR sddl[512], *sid = NULL;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, FALSE};
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision, written;
    PSECURITY_DESCRIPTOR sd = NULL, changed = NULL, published = NULL;
    PACL acl = NULL;
    PSID owner = NULL;
    ACCESS_ALLOWED_ACE *ace = NULL;
    Buffer secret = {0}, restored = {0}, cert = {0}, empty = {0};
    HANDLE file = INVALID_HANDLE_VALUE;
    BOOL ok = FALSE;
    if (!export_paths(p, folder, crt, key, error) || !file_read(key, &secret, error)) goto done;
    if (GetNamedSecurityInfoW(key, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, NULL, &acl, NULL, &sd) != ERROR_SUCCESS || !acl || acl->AceCount != 1 ||
        !GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
        !GetAce(acl, 0, (void **)&ace) || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
        ace->Mask != FILE_ALL_ACCESS || !EqualSid(&ace->SidStart, owner) || !ConvertSidToStringSidW(owner, &sid)) goto done;
    swprintf(sddl, 512, L"O:%lsD:P(A;OICI;FA;;;%ls)", sid, sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL)) goto done;
    swprintf(txn, MAX_PATH, L"%ls\\%ls.myca-export", folder, p->name);
    if (!CreateDirectoryW(txn, &sa)) goto done;
    swprintf(marker, MAX_PATH, L"%ls\\MyCA-v1", txn);
    if (!file_write_new(marker, &empty, &sa, error)) goto done;
    swprintf(staged, MAX_PATH, L"%ls\\key", txn);
    swprintf(marker, MAX_PATH, L"%ls\\replace", txn);
    if (!file_write_new(staged, &secret, &sa, error) || !file_write_new(marker, &empty, &sa, error)) goto done;
    swprintf(staged, MAX_PATH, L"%ls\\cert", txn);
    swprintf(backup, MAX_PATH, L"%ls\\old.cert", txn);
    if (!pem_encode(p->cert->pbCertEncoded, p->cert->cbCertEncoded, "CERTIFICATE", &cert, error) ||
        !file_write_new(staged, &cert, &sa, error) || !ReplaceFileW(crt, staged, backup, 0, NULL, NULL)) goto done;
    file = CreateFileW(key, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, "previous", 8, &written, NULL) || written != 8) goto done;
    CloseHandle(file);
    file = INVALID_HANDLE_VALUE;
    swprintf(sddl, 512, L"D:P(A;;FA;;;%ls)(A;;FR;;;LS)", sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &changed, NULL) ||
        !SetFileSecurityW(key, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, changed)) goto done;
    if (export_pem(p, folder, FALSE, error) || !file_read(key, &restored, error)) goto done;
    if (GetNamedSecurityInfoW(key, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &acl, NULL, &published) != ERROR_SUCCESS ||
        !acl || acl->AceCount != 2 || !GetAce(acl, 1, (void **)&ace) ||
        !IsWellKnownSid(&ace->SidStart, WinLocalServiceSid)) goto done;
    ok = restored.size == secret.size && !memcmp(restored.data, secret.data, secret.size) &&
         GetFileAttributesW(txn) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    LocalFree(changed); LocalFree(published); LocalFree(sd); LocalFree(sid); LocalFree(sa.lpSecurityDescriptor);
    buffer_free(&secret, TRUE); buffer_free(&restored, TRUE); buffer_free(&cert, FALSE);
    return ok;
}

static BOOL locked_key_preserves_certificate(Profile *p, const WCHAR *folder, const WCHAR *crt,
                                             const WCHAR *key, WCHAR *error)
{
    Buffer before = {0}, after = {0};
    HANDLE lock = CreateFileW(key, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    BOOL ok = FALSE;
    if (lock != INVALID_HANDLE_VALUE) {
        ok = file_read(crt, &before, error) && !export_pem(p, folder, TRUE, error) &&
             file_read(crt, &after, error) && before.size == after.size && !memcmp(before.data, after.data, before.size);
        CloseHandle(lock);
    }
    buffer_free(&before, FALSE); buffer_free(&after, FALSE);
    return ok;
}

static void cleanup_directory(const WCHAR *directory)
{
    WCHAR pattern[MAX_PATH], path[MAX_PATH];
    WIN32_FIND_DATAW found;
    HANDLE find;
    swprintf(pattern, MAX_PATH, L"%ls\\*", directory);
    find = FindFirstFileW(pattern, &found);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            swprintf(path, MAX_PATH, L"%ls\\%ls", directory, found.cFileName);
            DeleteFileW(path);
        } while (FindNextFileW(find, &found));
        FindClose(find);
    }
    RemoveDirectoryW(directory);
}

int wmain(int argc, WCHAR **argv)
{
    Document doc = {0}, reopened = {0}, older = {0}, invalid = {0};
    WCHAR directory[MAX_PATH] = L"", temp[MAX_PATH], random[17], error[ERR_CAP] = L"";
    WCHAR path[MAX_PATH], copy[MAX_PATH], crt[MAX_PATH], key[MAX_PATH], root_key[96] = L"", leaf_key[96] = L"";
    WCHAR names[MAX_SANS][254], canonical[DNS_CAP];
    WCHAR subject[ROOT_NAME_CAP];
    WSADATA sockets;
    DWORD count, written;
    const char existing[] = "previous key contents";
    Profile *p;
    PCCERT_CONTEXT original = NULL, fresh = NULL, renewed_root = NULL, edited = NULL;
    Buffer first = {0}, second = {0};
    SYSTEMTIME start, end;
    HANDLE file = INVALID_HANDLE_VALUE;
    BOOL keep = argc == 3 && !wcscmp(argv[1], L"--export"), ok = FALSE;
    if (WSAStartup(MAKEWORD(2, 2), &sockets)) return 1;
    CHECK(!profile_name_valid(L"../root") && !profile_name_valid(L"root") && !profile_name_valid(L"COM1"));
    CHECK(domains_parse(L"EXAMPLE.com, *.example.com; 127.0.0.1 ::1 example.com", names, &count, canonical, error));
    CHECK(count == 4 && !wcscmp(names[0], L"example.com"));
    CHECK(!domains_parse(L"*.com", names, &count, NULL, error));
    CHECK(!domains_parse(L"foo.*.example.com", names, &count, NULL, error));
    if (keep) {
        CHECK(wcslen(argv[2]) < MAX_PATH - 64);
        wcscpy(directory, argv[2]);
    } else {
        CHECK(GetTempPathW(MAX_PATH, temp) && random_hex(random, 8, error));
        swprintf(directory, MAX_PATH, L"%lsMyCA-%ls", temp, random);
        CHECK(CreateDirectoryW(directory, NULL));
    }
    swprintf(path, MAX_PATH, L"%ls\\Certificate authority.myca", directory);
    swprintf(copy, MAX_PATH, L"%ls\\Copy.myca", directory);
    CHECK(!document_new(&doc, L"", error) && !doc.root.cert && !doc.root.container[0]);
    CHECK(!document_new(&doc, L" \t\u3000", error) && !doc.root.cert && !doc.root.container[0]);
    CHECK(document_new(&doc, L"  R&D, \u7814\u53d1 Root  ", error));
    CHECK(CertGetNameStringW(doc.root.cert, CERT_NAME_ATTR_TYPE, 0, (void *)szOID_COMMON_NAME, subject, ROOT_NAME_CAP) > 1);
    CHECK(!wcscmp(subject, L"R&D, \u7814\u53d1 Root"));
    CHECK(document_dirty(&doc) && !document_undo(&doc) && !document_new(&doc, L"Other Root", error));
    wcscpy(root_key, doc.root.container);
    CHECK(FileTimeToSystemTime(&doc.root.cert->pCertInfo->NotBefore, &start));
    CHECK(FileTimeToSystemTime(&doc.root.cert->pCertInfo->NotAfter, &end));
    CHECK(end.wYear == start.wYear + 10 && start.wMonth == end.wMonth);
    CHECK(export_pem(&doc.root, directory, FALSE, error));
    CHECK(document_issue(&doc, L"mysite", L"EXAMPLE.com *.example.com 127.0.0.1 ::1", error));
    CHECK(!document_issue(&doc, L"MYSITE", L"other.example.com", error));
    p = document_find(&doc, L"Mysite");
    CHECK(p);
    wcscpy(leaf_key, p->container);
    original = CertDuplicateCertificateContext(p->cert);
    CHECK(ticks(p->cert->pCertInfo->NotAfter) - ticks(p->cert->pCertInfo->NotBefore) == 30ULL * 86400 * 10000000);
    CHECK(document_validate(&doc, error));
    wcscpy(canonical, p->domains);
    wcscpy(p->domains, L"0:0:0:0:0:0:0:1 127.0.0.1 *.EXAMPLE.COM EXAMPLE.COM");
    CHECK(document_validate(&doc, error));
    wcscpy(p->domains, L"other.test *.example.com 127.0.0.1 ::1");
    CHECK(!document_validate(&doc, error));
    wcscpy(p->domains, L"example.com *.example.com 127.0.0.2 ::1");
    CHECK(!document_validate(&doc, error));
    wcscpy(p->domains, L"example.com *.example.com");
    CHECK(!document_validate(&doc, error));
    wcscpy(p->domains, canonical);
    CHECK(export_pem(p, directory, FALSE, error));
    CHECK(export_paths(p, directory, crt, key, error) && file_read(key, &first, error));
    CHECK(!export_pem(p, directory, FALSE, error));
    CHECK(document_undo(&doc) && !doc.sites && !document_undo(&doc));
    CHECK(document_redo(&doc) && equal_cert(doc.sites->cert, original));
    {
        WCHAR legacy[MAX_PATH];
        const BYTE sentinel = 0x4d;
        BYTE actual;
        swprintf(legacy, MAX_PATH, L"%ls\\RoOt.McA", directory);
        CHECK(!document_save(&doc, legacy, error) && document_dirty(&doc));
        CHECK(GetFileAttributesW(legacy) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
        file = CreateFileW(legacy, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(file != INVALID_HANDLE_VALUE && WriteFile(file, &sentinel, 1, &written, NULL) && written == 1);
        CloseHandle(file); file = INVALID_HANDLE_VALUE;
        CHECK(!document_save(&doc, legacy, error));
        file = CreateFileW(legacy, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(file != INVALID_HANDLE_VALUE && GetFileSize(file, NULL) == 1);
        CHECK(ReadFile(file, &actual, 1, &written, NULL) && written == 1 && actual == sentinel);
        CloseHandle(file); file = INVALID_HANDLE_VALUE;
        CHECK(DeleteFileW(legacy));
    }
    CHECK(document_save(&doc, path, error) && !document_dirty(&doc));
    CHECK(document_open(&older, path, error));
    CHECK(equal_cert(older.root.cert, doc.root.cert) && equal_cert(older.sites->cert, original));
    CHECK(document_renew(&doc, L"mysite", error));
    fresh = CertDuplicateCertificateContext(p->cert);
    CHECK(!equal_cert(original, fresh) && document_dirty(&doc));
    CHECK(document_undo(&doc) && equal_cert(p->cert, original) && !document_dirty(&doc));
    CHECK(document_redo(&doc) && equal_cert(p->cert, fresh) && document_dirty(&doc));
    CHECK(locked_key_preserves_certificate(p, directory, crt, key, error));
    CHECK(recover_interrupted_export(p, directory, error));
    CHECK(export_pem(p, directory, TRUE, error) && file_read(key, &second, error));
    CHECK(first.size == second.size && !memcmp(first.data, second.data, first.size));
    /* A locked certificate must restore even an unrelated previous key. */
    file = CreateFileW(key, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE && WriteFile(file, existing, sizeof(existing), &written, NULL) && written == sizeof(existing));
    CloseHandle(file); file = INVALID_HANDLE_VALUE;
    file = CreateFileW(crt, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(!export_pem(p, directory, TRUE, error));
    CloseHandle(file); file = INVALID_HANDLE_VALUE;
    buffer_free(&second, TRUE);
    CHECK(file_read(key, &second, error) && second.size == sizeof(existing) && !memcmp(second.data, existing, second.size));
    CHECK(DeleteFileW(key) && CreateDirectoryW(key, NULL));
    CHECK(!export_pem(p, directory, TRUE, error) && RemoveDirectoryW(key));
    CHECK(export_pem(p, directory, TRUE, error));
    CHECK(save_with_explicit_acl(&doc, path, error));
    CHECK(document_renew(&older, L"mysite", error) && !document_save(&older, path, error));
    CHECK(document_dirty(&older));
    CHECK(document_open(&reopened, path, error) && equal_cert(reopened.sites->cert, fresh));
    CHECK(document_undo(&doc) && document_dirty(&doc));
    CHECK(document_save(&doc, copy, error) && !document_dirty(&doc));
    CHECK(document_redo(&doc) && document_dirty(&doc));
    CHECK(document_undo(&doc) && !document_dirty(&doc));
    CHECK(document_issue(&doc, L"discard", L"localhost", error) && !document_redo(&doc));
    CHECK(document_undo(&doc) && !document_dirty(&doc));
    CHECK(document_renew(&doc, L"mysite", error) && !document_redo(&doc));
    {
        FILETIME expiry = doc.root.cert->pCertInfo->NotAfter;
        doc.root.cert->pCertInfo->NotAfter = doc.root.cert->pCertInfo->NotBefore;
        CHECK(!document_renew(&doc, L"mysite", error));
        CHECK(document_renew_root(&doc, error));
        CHECK(CompareFileTime(&doc.root.cert->pCertInfo->NotAfter, &doc.root.cert->pCertInfo->NotBefore) > 0);
        CHECK(document_undo(&doc));
        doc.root.cert->pCertInfo->NotAfter = expiry;
    }
    CHECK(!document_open(&invalid, crt, error) && !invalid.root.cert);
    CHECK(!document_save(&doc, directory, error) && document_dirty(&doc) && !_wcsicmp(doc.path, copy));
    document_close(&doc);
    CHECK(document_open(&doc, copy, error) && equal_cert(doc.sites->cert, original));
    CHECK(equal_cert(doc.root.cert, older.root.cert) && !document_undo(&doc));

    CHECK(document_renew_root(&doc, error) && document_dirty(&doc));
    renewed_root = CertDuplicateCertificateContext(doc.root.cert);
    CHECK(!CertCompareIntegerBlob(&renewed_root->pCertInfo->SerialNumber, &older.root.cert->pCertInfo->SerialNumber));
    CHECK(!wcscmp(root_key, doc.root.container));
    CHECK(CertCompareCertificateName(X509_ASN_ENCODING, &renewed_root->pCertInfo->Subject, &older.root.cert->pCertInfo->Subject));
    CHECK(CertComparePublicKeyInfo(X509_ASN_ENCODING, &renewed_root->pCertInfo->SubjectPublicKeyInfo, &older.root.cert->pCertInfo->SubjectPublicKeyInfo));
    CHECK(equal_cert(doc.sites->cert, original) && document_validate(&doc, error));
    CHECK(document_undo(&doc) && !document_dirty(&doc) && equal_cert(doc.root.cert, older.root.cert));
    CHECK(document_redo(&doc) && equal_cert(doc.root.cert, renewed_root));
    CHECK(document_issue(&doc, L"taken", L"localhost", error));
    CHECK(!document_edit(&doc, L"mysite", L"TAKEN", L"localhost", error));
    CHECK(document_undo(&doc) && !document_find(&doc, L"taken"));
    {
        uint64_t revision = doc.revision;
        CHECK(!document_edit(&doc, L"mysite", L"root", L"localhost", error));
        CHECK(!document_edit(&doc, L"mysite", L"gateway", L"bad..example", error));
        CHECK(document_edit(&doc, L"mysite", L"mysite", L"EXAMPLE.COM,*.example.com 127.0.0.1 ::1", error));
        CHECK(doc.revision == revision && equal_cert(doc.sites->cert, original) && !document_find(&doc, L"gateway"));
    }
    CHECK(document_edit(&doc, L"mysite", L"gateway", L"GATEWAY.example.com; *.gateway.example.com 192.0.2.5", error));
    CHECK(!document_redo(&doc) && !document_find(&doc, L"mysite") && doc.sites == document_find(&doc, L"GATEWAY"));
    CHECK(!wcscmp(doc.sites->container, leaf_key) && !wcscmp(doc.sites->domains, L"gateway.example.com; *.gateway.example.com; 192.0.2.5"));
    edited = CertDuplicateCertificateContext(doc.sites->cert);
    CHECK(!equal_cert(edited, original) && document_validate(&doc, error));
    CHECK(document_undo(&doc) && equal_cert(doc.sites->cert, original) && !wcscmp(doc.sites->name, L"mysite"));
    CHECK(!wcscmp(doc.sites->domains, older.sites->domains));
    CHECK(document_undo(&doc) && !document_dirty(&doc) && equal_cert(doc.root.cert, older.root.cert));
    CHECK(document_redo(&doc) && document_redo(&doc) && equal_cert(doc.sites->cert, edited));
    CHECK(document_save(&doc, copy, error));
    document_close(&doc);
    CHECK(document_open(&doc, copy, error) && equal_cert(doc.root.cert, renewed_root));
    CHECK(doc.sites == document_find(&doc, L"gateway") && equal_cert(doc.sites->cert, edited));
    CHECK(!wcscmp(doc.sites->domains, L"gateway.example.com; *.gateway.example.com; 192.0.2.5"));
    CHECK(export_pem(&doc.root, directory, TRUE, error) && export_pem(doc.sites, directory, FALSE, error));
    ok = TRUE;
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    document_close(&doc); document_close(&reopened); document_close(&older); document_close(&invalid);
    if (original) CertFreeCertificateContext(original);
    if (fresh) CertFreeCertificateContext(fresh);
    if (renewed_root) CertFreeCertificateContext(renewed_root);
    if (edited) CertFreeCertificateContext(edited);
    buffer_free(&first, TRUE); buffer_free(&second, TRUE);
    crypto_key_delete(root_key); crypto_key_delete(leaf_key);
    if (directory[0] && !keep) cleanup_directory(directory);
    WSACleanup();
    if (ok) puts("PASS: document history, ESENT open/save/save as, concurrent saves, root renewal, website edits and PEM export");
    return ok ? 0 : 1;
}
