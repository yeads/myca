#include "app.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    WCHAR name[NAME_CAP];
    WCHAR domains[DNS_CAP];
} SiteDetails;

/* A creation owns its detached site while on the redo stack. Reissuance
   owns the alternate certificate. A NULL site identifies the document root. */
struct Change {
    Profile *site;
    PCCERT_CONTEXT alternate;
    SiteDetails *details;
    uint64_t before, after;
    Change *next;
};

static void release_profile(Profile *p)
{
    if (p->cert) CertFreeCertificateContext(p->cert);
    if (p->temporary_key) crypto_key_delete(p->container);
}

static void clear_changes(Change *change, BOOL undone)
{
    while (change) {
        Change *next = change->next;
        if (change->alternate) CertFreeCertificateContext(change->alternate);
        else if (undone) { release_profile(change->site); free(change->site); }
        free(change->details);
        free(change);
        change = next;
    }
}

void document_close(Document *doc)
{
    Profile *p = doc->sites;
    clear_changes(doc->undo, FALSE);
    clear_changes(doc->redo, TRUE);
    while (p) {
        Profile *next = p->next;
        release_profile(p);
        free(p);
        p = next;
    }
    release_profile(&doc->root);
    memset(doc, 0, sizeof(*doc));
}

BOOL document_new(Document *doc, const WCHAR *root_name, WCHAR *error)
{
    Profile *p = &doc->root;
    WCHAR subject[ROOT_NAME_CAP], container[96];
    WORD classes[ROOT_NAME_CAP];
    size_t first = 0, end = wcslen(root_name);
    if (p->cert) return fail(error, L"This document already has a root certificate.");
    if (end >= ROOT_NAME_CAP) return fail(error, L"Use up to 64 characters for the root certificate name.");
    if (end && !GetStringTypeW(CT_CTYPE1, root_name, (int)end, classes))
        return win_fail(error, L"Cannot read the root certificate name.");
    while (first < end && (classes[first] & C1_SPACE)) ++first;
    while (end > first && (classes[end - 1] & C1_SPACE)) --end;
    if (first == end) return fail(error, L"Enter a name for the root certificate.");
    wmemcpy(subject, root_name + first, end - first);
    subject[end - first] = 0;
    if (!crypto_key_create(container, 3072, FALSE, error)) return FALSE;
    if (!crypto_issue(NULL, container, container, subject, NULL, &p->cert, error)) {
        crypto_key_delete(container);
        return FALSE;
    }
    wcscpy(p->name, L"root");
    wcscpy(p->container, container);
    p->temporary_key = TRUE;
    return TRUE;
}

BOOL document_dirty(const Document *doc)
{
    return !doc->path[0] || doc->revision != doc->saved_revision;
}

Profile *document_find(const Document *doc, const WCHAR *name)
{
    Profile *p;
    for (p = doc->sites; p; p = p->next)
        if (!_wcsicmp(p->name, name)) return p;
    return NULL;
}

static void record_change(Document *doc, Change *change)
{
    clear_changes(doc->redo, TRUE);
    doc->redo = NULL;
    change->before = doc->revision;
    change->after = ++doc->last_revision;
    doc->revision = change->after;
    change->next = doc->undo;
    doc->undo = change;
}

static BOOL name_available(const Document *doc, const WCHAR *name, const Profile *current, WCHAR *error)
{
    Profile *found;
    if (!profile_name_valid(name)) return fail(error, L"Use 1 to 63 letters, digits, hyphens or underscores and a non-reserved name.");
    found = document_find(doc, name);
    if (found && found != current) return fail(error, L"A certificate with this name already exists.");
    return TRUE;
}

BOOL document_issue(Document *doc, const WCHAR *name, const WCHAR *domains, WCHAR *error)
{
    WCHAR names[MAX_SANS][254];
    DWORD count;
    Profile *p;
    Change *change;
    if (!name_available(doc, name, NULL, error)) return FALSE;
    p = calloc(1, sizeof(*p));
    change = calloc(1, sizeof(*change));
    if (!p || !change) { fail(error, L"Out of memory."); goto bad; }
    wcscpy(p->name, name);
    if (!domains_parse(domains, names, &count, p->domains, error) ||
        !crypto_key_create(p->container, 2048, TRUE, error)) goto bad;
    p->temporary_key = TRUE;
    if (!crypto_issue(doc->root.cert, doc->root.container, p->container,
        wcslen(names[0]) <= 64 ? names[0] : name, p->domains, &p->cert, error)) goto bad;
    p->next = doc->sites;
    doc->sites = p;
    change->site = p;
    record_change(doc, change);
    return TRUE;
bad:
    if (p) release_profile(p);
    free(p); free(change);
    return FALSE;
}

static void swap_text(WCHAR *a, WCHAR *b)
{
    WCHAR tmp[DNS_CAP];
    wcscpy(tmp, a);
    wcscpy(a, b);
    wcscpy(b, tmp);
}

static void swap_version(Document *doc, Change *change)
{
    Profile *p = change->site ? change->site : &doc->root;
    PCCERT_CONTEXT previous = p->cert;
    p->cert = change->alternate;
    change->alternate = previous;
    if (change->details) {
        swap_text(p->name, change->details->name);
        swap_text(p->domains, change->details->domains);
    }
}

static BOOL replace_certificate(Document *doc, Profile *site, PCCERT_CONTEXT fresh, const SiteDetails *details, WCHAR *error)
{
    Change *change = calloc(1, sizeof(*change));
    if (change && details) change->details = malloc(sizeof(*details));
    if (!change || (details && !change->details)) {
        free(change);
        CertFreeCertificateContext(fresh);
        return fail(error, L"Out of memory.");
    }
    if (details) *change->details = *details;
    change->site = site;
    change->alternate = fresh;
    swap_version(doc, change);
    record_change(doc, change);
    return TRUE;
}

BOOL document_renew_root(Document *doc, WCHAR *error)
{
    PCCERT_CONTEXT fresh;
    if (!doc->root.cert) return fail(error, L"The document has no root certificate.");
    if (!crypto_renew_root(&doc->root, &fresh, error)) return FALSE;
    return replace_certificate(doc, NULL, fresh, NULL, error);
}

static BOOL reissue_site(Document *doc, Profile *p, const WCHAR *name, const WCHAR *domains,
    BOOL editing, WCHAR *error)
{
    WCHAR names[MAX_SANS][254];
    SiteDetails details = {0};
    DWORD count;
    PCCERT_CONTEXT fresh;
    if (!domains_parse(domains, names, &count, editing ? details.domains : NULL, error)) return FALSE;
    if (editing) {
        wcscpy(details.name, name);
        domains = details.domains;
        if (!wcscmp(name, p->name) && !wcscmp(domains, p->domains)) return TRUE;
    }
    if (!crypto_issue(doc->root.cert, doc->root.container, p->container,
        wcslen(names[0]) <= 64 ? names[0] : name, domains, &fresh, error)) return FALSE;
    return replace_certificate(doc, p, fresh, editing ? &details : NULL, error);
}

BOOL document_renew(Document *doc, const WCHAR *name, WCHAR *error)
{
    Profile *p = document_find(doc, name);
    if (!p) return fail(error, L"Select a website certificate.");
    return reissue_site(doc, p, p->name, p->domains, FALSE, error);
}

BOOL document_edit(Document *doc, const WCHAR *current_name, const WCHAR *name, const WCHAR *domains, WCHAR *error)
{
    Profile *p = document_find(doc, current_name);
    if (!p) return fail(error, L"Select a website certificate.");
    if (!name_available(doc, name, p, error)) return FALSE;
    if (!wcscmp(name, p->name) && !wcscmp(domains, p->domains)) return TRUE;
    return reissue_site(doc, p, name, domains, TRUE, error);
}

static BOOL move_change(Document *doc, BOOL redo)
{
    Change **from = redo ? &doc->redo : &doc->undo;
    Change **to = redo ? &doc->undo : &doc->redo;
    Change *c = *from;
    if (!c) return FALSE;
    if (c->alternate) {
        swap_version(doc, c);
    } else if (redo) {
        c->site->next = doc->sites;
        doc->sites = c->site;
    } else {
        doc->sites = c->site->next;
        c->site->next = NULL;
    }
    doc->revision = redo ? c->after : c->before;
    *from = c->next;
    c->next = *to;
    *to = c;
    return TRUE;
}

BOOL document_undo(Document *doc) { return move_change(doc, FALSE); }
BOOL document_redo(Document *doc) { return move_change(doc, TRUE); }

static BOOL san_matches_names(const CERT_ALT_NAME_INFO *san, WCHAR names[][254], DWORD count)
{
    BOOL matched[MAX_SANS] = {FALSE};
    DWORD i, j;
    if (san->cAltEntry != count) return FALSE;
    for (i = 0; i < count; ++i) {
        BYTE ip[16];
        DWORD ip_size = parse_ip_address(names[i], ip);
        for (j = 0; j < count; ++j) {
            const CERT_ALT_NAME_ENTRY *entry = &san->rgAltEntry[j];
            if (matched[j]) continue;
            if (ip_size) {
                if (entry->dwAltNameChoice != CERT_ALT_NAME_IP_ADDRESS ||
                    entry->IPAddress.cbData != ip_size || memcmp(ip, entry->IPAddress.pbData, ip_size)) continue;
            } else if (entry->dwAltNameChoice != CERT_ALT_NAME_DNS_NAME ||
                       _wcsicmp(names[i], entry->pwszDNSName)) continue;
            matched[j] = TRUE;
            break;
        }
        if (j == count) return FALSE;
    }
    return TRUE;
}

static BOOL validate_site_names(const Profile *p, WCHAR *error)
{
    WCHAR names[MAX_SANS][254];
    DWORD count, i, size = 0;
    const CERT_INFO *info = p->cert->pCertInfo;
    const CERT_EXTENSION *ext = NULL;
    CERT_ALT_NAME_INFO *san = NULL;
    BOOL match;
    if (!domains_parse(p->domains, names, &count, NULL, error)) return FALSE;
    for (i = 0; i < info->cExtension; ++i) {
        if (strcmp(info->rgExtension[i].pszObjId, szOID_SUBJECT_ALT_NAME2)) continue;
        if (ext) return fail(error, L"Duplicate subject alternative name extension.");
        ext = &info->rgExtension[i];
    }
    if (!ext || !CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME,
        ext->Value.pbData, ext->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &san, &size))
        return fail(error, L"Invalid or missing subject alternative names in the website certificate.");
    match = san_matches_names(san, names, count);
    LocalFree(san);
    return match || fail(error, L"The stored domains do not match the website certificate's subject alternative names.");
}

BOOL document_validate(const Document *doc, WCHAR *error)
{
    const Profile *p = &doc->root;
    if (!p->cert || wcscmp(p->name, L"root") || p->domains[0]) return fail(error, L"Invalid root certificate record.");
    for (;;) {
        const BOOL root = p == &doc->root;
        DWORD size = 0;
        CERT_EXTENSION *ext;
        CERT_BASIC_CONSTRAINTS2_INFO *constraints = NULL;
        BOOL valid_role;
        if (!root) {
            if (!p->cert || !profile_name_valid(p->name)) return fail(error, L"Invalid website certificate record.");
            if (!validate_site_names(p, error)) return FALSE;
        }
        if (wcsncmp(p->container, L"MyCA-", 5) || wcslen(p->container) != 37 ||
            wcsspn(p->container + 5, L"0123456789abcdef") != 32) return fail(error, L"Invalid key container identifier.");
        ext = CertFindExtension(szOID_BASIC_CONSTRAINTS2, p->cert->pCertInfo->cExtension, p->cert->pCertInfo->rgExtension);
        if (!ext || !CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, ext->Value.pbData,
            ext->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &constraints, &size)) return fail(error, L"Invalid certificate constraints.");
        valid_role = (constraints->fCA != FALSE) == root;
        LocalFree(constraints);
        if (!valid_role || !CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
            (void *)p->cert, CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, (void *)doc->root.cert, 0, NULL))
            return fail(error, L"Certificate validation failed for this authority.");
        if (!crypto_attach(p->cert, p->container, error)) return FALSE;
        p = root ? doc->sites : p->next;
        if (!p) return TRUE;
    }
}
