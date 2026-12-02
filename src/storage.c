#include "app.h"
#include <esent.h>
#include <stdlib.h>
#include <string.h>

#ifndef JET_prepInsert
#define JET_prepInsert 0
#endif

#ifndef JET_paramPersistedLostFlushDetection
#define JET_paramPersistedLostFlushDetection 193
#endif

enum { COL_NAME, COL_DOMAINS, COL_CONTAINER, COL_CERT, COLUMN_COUNT };
static const char *const columns[] = { "Name", "SubjectAltNames", "KeyContainer", "CertificateDER" };
static const char table_name[] = "MyCA_Certificates_v1";

typedef struct {
    JET_INSTANCE instance;
    JET_SESID session;
    JET_DBID db;
    JET_TABLEID table;
    JET_COLUMNID column[COLUMN_COUNT];
} Database;

static BOOL jet_ok(JET_ERR code, WCHAR *error)
{
    if (code >= JET_errSuccess) return TRUE;
    if (error) swprintf(error, ERR_CAP, L"Cannot process the MyCA document (ESENT error %ld).", (long)code);
    return FALSE;
}

static BOOL schema(Database *db, BOOL write, WCHAR *error)
{
    size_t i;
    JET_ERR code = write ? JetCreateTableA(db->session, db->db, table_name, 1, 100, &db->table)
        : JetOpenTableA(db->session, db->db, table_name, NULL, 0, JET_bitTableReadOnly, &db->table);
    if (!jet_ok(code, error)) return FALSE;
    for (i = 0; i < COLUMN_COUNT; ++i) {
        JET_COLUMNDEF def = {0};
        def.cbStruct = sizeof(def);
        if (write) {
            def.coltyp = JET_coltypLongBinary;
            code = JetAddColumnA(db->session, db->table, columns[i], &def, NULL, 0, &db->column[i]);
        } else {
            code = JetGetTableColumnInfoA(db->session, db->table, columns[i], &def, sizeof(def), JET_ColInfo);
            if (code >= 0 && def.coltyp != JET_coltypLongBinary) return fail(error, L"Invalid MyCA document schema.");
            db->column[i] = def.columnid;
        }
        if (!jet_ok(code, error)) return FALSE;
    }
    return TRUE;
}

static BOOL write_row(Database *db, const Profile *p, WCHAR *error)
{
    const WCHAR *fields[] = { p->name, p->domains, p->container };
    size_t i;
    if (!jet_ok(JetPrepareUpdate(db->session, db->table, JET_prepInsert), error)) return FALSE;
    for (i = 0; i < COL_CERT; ++i) {
        DWORD size = (DWORD)((wcslen(fields[i]) + 1) * sizeof(WCHAR));
        if (!jet_ok(JetSetColumn(db->session, db->table, db->column[i], fields[i], size, 0, NULL), error)) return FALSE;
    }
    return jet_ok(JetSetColumn(db->session, db->table, db->column[COL_CERT], p->cert->pbCertEncoded,
                        p->cert->cbCertEncoded, 0, NULL), error) &&
           jet_ok(JetUpdate(db->session, db->table, NULL, 0, NULL), error);
}

static BOOL read_text(Database *db, int col, WCHAR *text, DWORD capacity, WCHAR *error)
{
    DWORD bytes = 0;
    JET_ERR code = JetRetrieveColumn(db->session, db->table, db->column[col], text,
        capacity * sizeof(WCHAR), &bytes, 0, NULL);
    if (!jet_ok(code, error)) return FALSE;
    if (code != JET_errSuccess || !bytes || bytes > capacity * sizeof(WCHAR) || bytes % sizeof(WCHAR) ||
        wmemchr(text, 0, bytes / sizeof(WCHAR)) != text + bytes / sizeof(WCHAR) - 1)
        return fail(error, L"Invalid text in the certificate record.");
    return TRUE;
}

static BOOL read_row(Database *db, Document *doc, Profile ***tail, WCHAR *error)
{
    WCHAR name[NAME_CAP];
    Profile *p;
    Buffer der = {0};
    DWORD bytes = 0;
    JET_ERR code;
    if (!read_text(db, COL_NAME, name, NAME_CAP, error)) return FALSE;
    if (!wcscmp(name, L"root")) {
        p = &doc->root;
        if (p->cert) return fail(error, L"The document contains more than one root certificate.");
    } else {
        if (!profile_name_valid(name) || document_find(doc, name)) return fail(error, L"Invalid or duplicate certificate name.");
        p = calloc(1, sizeof(*p));
        if (!p) return fail(error, L"Out of memory.");
        **tail = p;
        *tail = &p->next;
    }
    wcscpy(p->name, name);
    if (!read_text(db, COL_DOMAINS, p->domains, DNS_CAP, error) ||
        !read_text(db, COL_CONTAINER, p->container, 96, error)) return FALSE;
    code = JetRetrieveColumn(db->session, db->table, db->column[COL_CERT], NULL, 0, &der.size, 0, NULL);
    if (!jet_ok(code, error)) return FALSE;
    if (!der.size || der.size > 1024 * 1024) return fail(error, L"Invalid certificate size.");
    der.data = malloc(der.size);
    if (!der.data) return fail(error, L"Out of memory.");
    code = JetRetrieveColumn(db->session, db->table, db->column[COL_CERT], der.data, der.size, &bytes, 0, NULL);
    if (code == JET_errSuccess && bytes == der.size)
        p->cert = CertCreateCertificateContext(X509_ASN_ENCODING, der.data, der.size);
    buffer_free(&der, FALSE);
    return p->cert != NULL || fail(error, L"Cannot decode the stored certificate.");
}

static BOOL transfer_rows(Database *db, Document *doc, BOOL write, WCHAR *error)
{
    Profile *p, **tail = &doc->sites;
    JET_ERR code;
    if (!schema(db, write, error)) return FALSE;
    if (write) {
        if (!write_row(db, &doc->root, error)) return FALSE;
        for (p = doc->sites; p; p = p->next)
            if (!write_row(db, p, error)) return FALSE;
        return TRUE;
    }
    code = JetMove(db->session, db->table, (LONG)JET_MoveFirst, 0);
    while (code != JET_errNoCurrentRecord) {
        if (!jet_ok(code, error) || !read_row(db, doc, &tail, error)) return FALSE;
        code = JetMove(db->session, db->table, JET_MoveNext, 0);
    }
    return document_validate(doc, error);
}

/* Save to a new database and shut it down cleanly before publishing it.
   No live database or recovery log is shared with the editing session. */
static BOOL transfer(Document *doc, const WCHAR *path, BOOL write, WCHAR *error)
{
    Database db = {0};
    BOOL ok = FALSE, transaction = FALSE;
    JET_ERR code;
    db.session = JET_sesidNil; db.db = JET_dbidNil; db.table = JET_tableidNil;
    if (!jet_ok(JetCreateInstanceW(&db.instance, L"MyCA"), error)) return FALSE;
    if (!jet_ok(JetSetSystemParameterW(&db.instance, 0, JET_paramRecovery, 0, L"Off"), error) ||
        !jet_ok(JetSetSystemParameterW(&db.instance, 0, JET_paramMaxTemporaryTables, 0, NULL), error)) goto done;
    /* Windows 10+ can otherwise create a companion flush-map file. */
    code = JetSetSystemParameterW(&db.instance, 0, JET_paramPersistedLostFlushDetection, 0, NULL);
    if (code != JET_errInvalidParameter && !jet_ok(code, error)) goto done;
    if (!jet_ok(JetInit(&db.instance), error)) return FALSE; /* JetInit terminates a failed instance. */
    if (!jet_ok(JetBeginSessionW(db.instance, &db.session, NULL, NULL), error)) goto done;
    if (write) code = JetCreateDatabaseW(db.session, path, NULL, &db.db, 0);
    else {
        if (!jet_ok(JetAttachDatabaseW(db.session, path, JET_bitDbReadOnly), error)) goto done;
        code = JetOpenDatabaseW(db.session, path, NULL, &db.db, JET_bitDbReadOnly);
    }
    if (!jet_ok(code, error) || !jet_ok(JetBeginTransaction(db.session), error)) goto done;
    transaction = TRUE;
    if (!transfer_rows(&db, doc, write, error) || !jet_ok(JetCommitTransaction(db.session, 0), error)) goto done;
    transaction = FALSE;
    ok = TRUE;
done:
    if (db.table != JET_tableidNil) {
        code = JetCloseTable(db.session, db.table);
        if (ok) ok = jet_ok(code, error);
    }
    if (transaction) JetRollback(db.session, 0);
    if (db.db != JET_dbidNil) {
        code = JetCloseDatabase(db.session, db.db, 0);
        if (ok) ok = jet_ok(code, error);
    }
    if (db.session != JET_sesidNil) {
        code = JetEndSession(db.session, 0);
        if (ok) ok = jet_ok(code, error);
    }
    code = JetTerm(db.instance);
    return ok && jet_ok(code, error);
}

static BOOL full_path(const WCHAR *path, WCHAR full[MAX_PATH], WCHAR *error)
{
    DWORD n = GetFullPathNameW(path, MAX_PATH, full, NULL);
    return (n && n < MAX_PATH) || fail(error, L"Invalid document path.");
}

static BOOL legacy_root_path(const WCHAR *full)
{
    const WCHAR *slash = wcsrchr(full, L'\\');
    return !_wcsicmp(slash ? slash + 1 : full, L"root.mca");
}

static BOOL same_version(const BY_HANDLE_FILE_INFORMATION *a, const BY_HANDLE_FILE_INFORMATION *b)
{
    return a->dwVolumeSerialNumber == b->dwVolumeSerialNumber && a->nFileIndexHigh == b->nFileIndexHigh &&
        a->nFileIndexLow == b->nFileIndexLow && a->nFileSizeHigh == b->nFileSizeHigh &&
        a->nFileSizeLow == b->nFileSizeLow && !CompareFileTime(&a->ftLastWriteTime, &b->ftLastWriteTime);
}

BOOL document_open(Document *doc, const WCHAR *path, WCHAR *error)
{
    WCHAR full[MAX_PATH];
    HANDLE file;
    BOOL ok;
    if (!full_path(path, full, error)) return FALSE;
    if (legacy_root_path(full)) return document_open_legacy(doc, full, error);
    file = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return win_fail(error, L"Cannot open the document.");
    ok = GetFileInformationByHandle(file, &doc->saved_file) || win_fail(error, L"Cannot read the document information.");
    if (ok) ok = transfer(doc, full, FALSE, error);
    CloseHandle(file);
    if (ok) wcscpy(doc->path, full);
    else document_close(doc);
    return ok;
}

static BOOL file_version(const WCHAR *path, BY_HANDLE_FILE_INFORMATION *info)
{
    HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD code;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (!GetFileInformationByHandle(file, info)) {
        code = GetLastError();
        CloseHandle(file);
        SetLastError(code);
        return FALSE;
    }
    CloseHandle(file);
    return TRUE;
}

BOOL document_save(Document *doc, const WCHAR *path, WCHAR *error)
{
    WCHAR full[MAX_PATH], tmp[MAX_PATH];
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE guard;
    BOOL ok = FALSE, exists;
    Profile *p;
    if (!full_path(path, full, error)) return FALSE;
    if (legacy_root_path(full))
        return fail(error, L"root.mca is reserved for legacy certificates. Choose a different document name.");
    if (!sibling_path(full, tmp, error)) return FALSE;
    guard = file_guard(full, error);
    if (guard == INVALID_HANDLE_VALUE) return FALSE;
    exists = GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES;
    if (!exists && GetLastError() != ERROR_FILE_NOT_FOUND) {
        win_fail(error, L"Cannot check the destination document."); goto done;
    }
    if (!_wcsicmp(full, doc->path) && (!exists || !file_version(full, &info) || !same_version(&doc->saved_file, &info))) {
        fail(error, L"The saved document has changed or moved. Use Save As to keep your changes in another file.");
        goto done;
    }
    if (!transfer(doc, tmp, TRUE, error)) goto done;
    if (!file_publish(tmp, full, exists, error)) goto done;
    wcscpy(doc->path, full);
    doc->saved_revision = doc->revision;
    doc->root.temporary_key = FALSE;
    for (p = doc->sites; p; p = p->next) p->temporary_key = FALSE;
    /* A rename can change the file ID on FAT. Query the final name while the
       guard is held, after making the published document's keys permanent. */
    if (file_version(full, &info)) {
        doc->saved_file = info;
        ok = TRUE;
    } else {
        memset(&doc->saved_file, 0, sizeof(doc->saved_file));
        win_fail(error, L"The document was saved but its version could not be read. Reopen it before saving again.");
    }
done:
    if (!ok) DeleteFileW(tmp);
    CloseHandle(guard);
    return ok;
}
