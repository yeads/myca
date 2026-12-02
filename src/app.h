#ifndef MYCA_APP_H
#define MYCA_APP_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stddef.h>
#include <wchar.h>

#define NAME_CAP 64
#define ROOT_NAME_CAP 65
#define DNS_CAP 8192
#define MAX_SANS 32
#define ERR_CAP 512

typedef struct { BYTE *data; DWORD size; } Buffer;
typedef struct Profile {
    WCHAR name[NAME_CAP];
    WCHAR domains[DNS_CAP];
    WCHAR container[96];
    PCCERT_CONTEXT cert;
    BOOL temporary_key;
    struct Profile *next;
} Profile;
typedef struct Change Change;
typedef struct {
    Profile root;
    Profile *sites;
    Change *undo, *redo;
    uint64_t revision, saved_revision, last_revision;
    WCHAR path[MAX_PATH];
    BY_HANDLE_FILE_INFORMATION saved_file;
} Document;

BOOL fail(WCHAR *error, const WCHAR *message);
BOOL win_fail(WCHAR *error, const WCHAR *message);
void buffer_free(Buffer *buffer, BOOL secret);
BOOL file_read(const WCHAR *path, Buffer *out, WCHAR *error);
BOOL file_write_new(const WCHAR *path, const Buffer *data, SECURITY_ATTRIBUTES *security, WCHAR *error);
BOOL file_publish(const WCHAR *staged, const WCHAR *destination, BOOL exists, WCHAR *error);
BOOL file_stage(const WCHAR *path, const Buffer *data, WCHAR temp[MAX_PATH], WCHAR *error);
BOOL sibling_path(const WCHAR *path, WCHAR out[MAX_PATH], WCHAR *error);
HANDLE file_guard(const WCHAR *path, WCHAR *error);
BOOL pem_encode(const BYTE *data, DWORD size, const char *label, Buffer *out, WCHAR *error);
BOOL random_hex(WCHAR *out, DWORD bytes, WCHAR *error);
BOOL profile_name_valid(const WCHAR *name);
DWORD parse_ip_address(const WCHAR *name, BYTE address[16]);
BOOL domains_parse(const WCHAR *text, WCHAR names[MAX_SANS][254], DWORD *count, WCHAR *canonical, WCHAR *error);
BOOL crypto_key_create(WCHAR container[96], DWORD bits, BOOL exportable, WCHAR *error);
void crypto_key_delete(const WCHAR *container);
BOOL crypto_attach(PCCERT_CONTEXT cert, const WCHAR *container, WCHAR *error);
BOOL crypto_issue(PCCERT_CONTEXT root, const WCHAR *signer_container,
    const WCHAR *key_container, const WCHAR *common_name, const WCHAR *domains,
    PCCERT_CONTEXT *result, WCHAR *error);
BOOL crypto_renew_root(const Profile *root, PCCERT_CONTEXT *result, WCHAR *error);
BOOL crypto_private_pem(const WCHAR *container, Buffer *out, WCHAR *error);

/* Constructors fill an empty document. The caller owns it until document_close. */
BOOL document_new(Document *doc, const WCHAR *root_name, WCHAR *error);
BOOL document_open_legacy(Document *doc, const WCHAR *root_path, WCHAR *error);
BOOL document_open(Document *doc, const WCHAR *path, WCHAR *error);
BOOL document_save(Document *doc, const WCHAR *path, WCHAR *error);
void document_close(Document *doc);
BOOL document_dirty(const Document *doc);
Profile *document_find(const Document *doc, const WCHAR *name);
BOOL document_issue(Document *doc, const WCHAR *name, const WCHAR *domains, WCHAR *error);
BOOL document_edit(Document *doc, const WCHAR *current_name, const WCHAR *name, const WCHAR *domains, WCHAR *error);
BOOL document_renew(Document *doc, const WCHAR *name, WCHAR *error);
BOOL document_renew_root(Document *doc, WCHAR *error);
BOOL document_undo(Document *doc);
BOOL document_redo(Document *doc);
BOOL document_validate(const Document *doc, WCHAR *error);
BOOL export_paths(const Profile *profile, const WCHAR *folder, WCHAR crt[MAX_PATH], WCHAR key[MAX_PATH], WCHAR *error);
BOOL export_pem(const Profile *profile, const WCHAR *folder, BOOL replace, WCHAR *error);
#endif
