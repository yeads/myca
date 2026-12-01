#include "app.h"
#include <stdlib.h>
#include <string.h>

static BOOL key_open(const WCHAR *container, HCRYPTPROV *prov, WCHAR *error)
{
    if (!CryptAcquireContextW(prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0))
        return win_fail(error, L"Cannot open the private key. Use the Windows account that created the certificate.");
    return TRUE;
}

BOOL crypto_key_create(WCHAR container[96], DWORD bits, BOOL exportable, WCHAR *error)
{
    WCHAR random[33];
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    BOOL ok;
    if (!random_hex(random, 16, error)) return FALSE;
    swprintf(container, 96, L"MyCA-%ls", random);
    if (!CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return win_fail(error, L"Cannot create the private key container.");
    ok = CryptGenKey(prov, AT_KEYEXCHANGE, (bits << 16) | (exportable ? CRYPT_EXPORTABLE : 0), &key);
    if (!ok) win_fail(error, L"Cannot generate the RSA private key.");
    if (key) CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
    if (!ok) crypto_key_delete(container);
    return ok;
}

void crypto_key_delete(const WCHAR *container)
{
    HCRYPTPROV unused = 0;
    if (container && *container)
        CryptAcquireContextW(&unused, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

BOOL crypto_attach(PCCERT_CONTEXT cert, const WCHAR *container, WCHAR *error)
{
    CRYPT_KEY_PROV_INFO info;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE acquired = 0;
    DWORD key_spec;
    BOOL release;
    memset(&info, 0, sizeof(info));
    info.pwszContainerName = (LPWSTR)container;
    info.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    info.dwProvType = PROV_RSA_AES;
    info.dwKeySpec = AT_KEYEXCHANGE;
    if (!CertSetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &info))
        return win_fail(error, L"Cannot associate the private key with the certificate.");
    if (!CryptAcquireCertificatePrivateKey(cert, CRYPT_ACQUIRE_COMPARE_KEY_FLAG | CRYPT_ACQUIRE_USE_PROV_INFO_FLAG,
        NULL, &acquired, &key_spec, &release))
        return win_fail(error, L"The private key is missing or does not match the certificate.");
    if (release) CryptReleaseContext((HCRYPTPROV)acquired, 0);
    return TRUE;
}

static BOOL encode(LPCSTR type, const void *value, CRYPT_DATA_BLOB *out, WCHAR *error)
{
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, type, value,
                            CRYPT_ENCODE_ALLOC_FLAG, NULL, &out->pbData, &out->cbData))
        return win_fail(error, L"Cannot encode the certificate data.");
    return TRUE;
}

static BOOL extension(CERT_EXTENSION *ext, LPSTR oid, BOOL critical, LPCSTR type, const void *value, WCHAR *error)
{
    ext->pszObjId = oid;
    ext->fCritical = critical;
    return encode(type, value, &ext->Value, error);
}

/* Apply the issuance date and serial to a copy. The caller owns the encoded
   subject, public key and extensions referenced by the certificate template. */
static BOOL sign_certificate(const CERT_INFO *template_info, PCCERT_CONTEXT root,
    HCRYPTPROV signer_key, const WCHAR *key_container, PCCERT_CONTEXT *result, WCHAR *error)
{
    CERT_INFO info = *template_info;
    SYSTEMTIME now, end;
    ULARGE_INTEGER ticks;
    BYTE serial[16], null_der[] = { 0x05, 0x00 };
    BYTE *encoded = NULL;
    DWORD encoded_size = 0;
    BOOL ok = FALSE;
    *result = NULL;
    if (!CryptGenRandom(signer_key, sizeof(serial), serial)) { win_fail(error, L"Cannot generate a serial number."); goto done; }
    serial[15] &= 0x7f; serial[0] |= 1;
    info.SerialNumber.pbData = serial; info.SerialNumber.cbData = sizeof(serial);
    info.SignatureAlgorithm.pszObjId = szOID_RSA_SHA256RSA;
    info.SignatureAlgorithm.Parameters.pbData = null_der;
    info.SignatureAlgorithm.Parameters.cbData = sizeof(null_der);
    info.Issuer = root ? root->pCertInfo->Subject : info.Subject;
    GetSystemTime(&now);
    now.wMilliseconds = 0;
    SystemTimeToFileTime(&now, &info.NotBefore);
    if (!root) {
        end = now;
        end.wYear = (WORD)(end.wYear + 10);
        if (end.wMonth == 2 && end.wDay == 29) end.wDay = 28;
        if (!SystemTimeToFileTime(&end, &info.NotAfter)) { win_fail(error, L"Cannot calculate the expiration date."); goto done; }
    } else {
        ticks.LowPart = info.NotBefore.dwLowDateTime; ticks.HighPart = info.NotBefore.dwHighDateTime;
        ticks.QuadPart += 30ULL * 24 * 60 * 60 * 10000000;
        info.NotAfter.dwLowDateTime = ticks.LowPart; info.NotAfter.dwHighDateTime = ticks.HighPart;
        if (CompareFileTime(&info.NotBefore, &root->pCertInfo->NotBefore) < 0 ||
            CompareFileTime(&info.NotAfter, &root->pCertInfo->NotAfter) > 0) {
            fail(error, L"Issuance requires a valid root with at least 30 days remaining."); goto done;
        }
    }
    if (!CryptSignAndEncodeCertificate(signer_key, AT_KEYEXCHANGE, X509_ASN_ENCODING,
        X509_CERT_TO_BE_SIGNED, &info, &info.SignatureAlgorithm, NULL, NULL, &encoded_size)) {
        win_fail(error, L"Cannot sign the certificate."); goto done;
    }
    encoded = (BYTE *)malloc(encoded_size);
    if (!encoded) { fail(error, L"Out of memory."); goto done; }
    if (!CryptSignAndEncodeCertificate(signer_key, AT_KEYEXCHANGE, X509_ASN_ENCODING,
        X509_CERT_TO_BE_SIGNED, &info, &info.SignatureAlgorithm, NULL, encoded, &encoded_size)) {
        win_fail(error, L"Cannot sign the certificate."); goto done;
    }
    *result = CertCreateCertificateContext(X509_ASN_ENCODING, encoded, encoded_size);
    if (!*result) { win_fail(error, L"Cannot read the certificate."); goto done; }
    if (!crypto_attach(*result, key_container, error)) goto done;
    ok = TRUE;
done:
    if (!ok && *result) { CertFreeCertificateContext(*result); *result = NULL; }
    free(encoded);
    return ok;
}

BOOL crypto_issue(PCCERT_CONTEXT root, const WCHAR *signer_container,
    const WCHAR *key_container, const WCHAR *common_name, const WCHAR *domains,
    PCCERT_CONTEXT *result, WCHAR *error)
{
    HCRYPTPROV subject_key = 0, signer_key = 0;
    CERT_INFO info;
    CERT_RDN_ATTR attr;
    CERT_RDN rdn;
    CERT_NAME_INFO subject;
    CERT_PUBLIC_KEY_INFO *public_key = NULL;
    DWORD public_size = 0, hash_size;
    BYTE ski[20], aki[20], ku;
    CERT_EXTENSION extensions[6];
    DWORD ext_count = 0, i, san_count = 0;
    CERT_BASIC_CONSTRAINTS2_INFO constraints;
    CRYPT_BIT_BLOB usage;
    CRYPT_DATA_BLOB keyid;
    CERT_AUTHORITY_KEY_ID2_INFO authority;
    CERT_ENHKEY_USAGE eku;
    LPSTR eku_oid = szOID_PKIX_KP_SERVER_AUTH;
    CERT_ALT_NAME_INFO san;
    CERT_ALT_NAME_ENTRY san_entries[MAX_SANS];
    WCHAR san_names[MAX_SANS][254];
    BYTE san_ips[MAX_SANS][16];
    BOOL ok = FALSE;
    *result = NULL;
    memset(&info, 0, sizeof(info));
    memset(extensions, 0, sizeof(extensions));
    memset(&constraints, 0, sizeof(constraints));
    memset(&authority, 0, sizeof(authority));
    memset(san_entries, 0, sizeof(san_entries));
    if (!key_open(key_container, &subject_key, error) || !key_open(signer_container, &signer_key, error)) goto done;
    if (!CryptExportPublicKeyInfo(subject_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, NULL, &public_size)) {
        win_fail(error, L"Cannot read the public key."); goto done;
    }
    public_key = (CERT_PUBLIC_KEY_INFO *)malloc(public_size);
    if (!public_key) { fail(error, L"Out of memory."); goto done; }
    if (!CryptExportPublicKeyInfo(subject_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, public_key, &public_size)) {
        win_fail(error, L"Cannot read the public key."); goto done;
    }
    memset(&attr, 0, sizeof(attr));
    attr.pszObjId = szOID_COMMON_NAME;
    attr.dwValueType = CERT_RDN_UTF8_STRING;
    attr.Value.pbData = (BYTE *)common_name;
    attr.Value.cbData = (DWORD)(wcslen(common_name) * sizeof(WCHAR));
    rdn.cRDNAttr = 1; rdn.rgRDNAttr = &attr;
    subject.cRDN = 1; subject.rgRDN = &rdn;
    if (!encode(X509_UNICODE_NAME, &subject, &info.Subject, error)) goto done;
    info.dwVersion = CERT_V3;
    info.SubjectPublicKeyInfo = *public_key;
    constraints.fCA = root == NULL;
    constraints.fPathLenConstraint = root == NULL;
    constraints.dwPathLenConstraint = 0;
    if (!extension(&extensions[ext_count++], szOID_BASIC_CONSTRAINTS2, TRUE, X509_BASIC_CONSTRAINTS2, &constraints, error)) goto done;
    ku = root ? (CERT_DIGITAL_SIGNATURE_KEY_USAGE | CERT_KEY_ENCIPHERMENT_KEY_USAGE)
              : (CERT_KEY_CERT_SIGN_KEY_USAGE | CERT_CRL_SIGN_KEY_USAGE);
    usage.cbData = 1; usage.pbData = &ku; usage.cUnusedBits = root ? 5 : 1;
    if (!extension(&extensions[ext_count++], szOID_KEY_USAGE, TRUE, X509_KEY_USAGE, &usage, error)) goto done;
    hash_size = sizeof(ski);
    if (!CryptHashPublicKeyInfo(subject_key, CALG_SHA1, 0, X509_ASN_ENCODING, public_key, ski, &hash_size)) {
        win_fail(error, L"Cannot calculate the key identifier."); goto done;
    }
    keyid.pbData = ski; keyid.cbData = hash_size;
    if (!extension(&extensions[ext_count++], szOID_SUBJECT_KEY_IDENTIFIER, FALSE, X509_OCTET_STRING, &keyid, error)) goto done;
    if (root) {
        hash_size = sizeof(aki);
        if (!CryptHashPublicKeyInfo(signer_key, CALG_SHA1, 0, X509_ASN_ENCODING,
                                   &root->pCertInfo->SubjectPublicKeyInfo, aki, &hash_size)) {
            win_fail(error, L"Cannot calculate the issuer key identifier."); goto done;
        }
        authority.KeyId.pbData = aki; authority.KeyId.cbData = hash_size;
    } else authority.KeyId = keyid;
    if (!extension(&extensions[ext_count++], szOID_AUTHORITY_KEY_IDENTIFIER2, FALSE, X509_AUTHORITY_KEY_ID2, &authority, error)) goto done;
    if (root) {
        eku.cUsageIdentifier = 1; eku.rgpszUsageIdentifier = &eku_oid;
        if (!extension(&extensions[ext_count++], szOID_ENHANCED_KEY_USAGE, FALSE, X509_ENHANCED_KEY_USAGE, &eku, error)) goto done;
        if (!domains_parse(domains, san_names, &san_count, NULL, error)) goto done;
        for (i = 0; i < san_count; ++i) {
            int family = 0;
            if (InetPtonW(AF_INET, san_names[i], san_ips[i]) == 1) family = AF_INET;
            else if (InetPtonW(AF_INET6, san_names[i], san_ips[i]) == 1) family = AF_INET6;
            if (family) {
                san_entries[i].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
                san_entries[i].IPAddress.pbData = san_ips[i];
                san_entries[i].IPAddress.cbData = family == AF_INET ? 4 : 16;
            } else {
                san_entries[i].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
                san_entries[i].pwszDNSName = san_names[i];
            }
        }
        san.cAltEntry = san_count; san.rgAltEntry = san_entries;
        if (!extension(&extensions[ext_count++], szOID_SUBJECT_ALT_NAME2, FALSE, X509_ALTERNATE_NAME, &san, error)) goto done;
    }
    info.cExtension = ext_count; info.rgExtension = extensions;
    ok = sign_certificate(&info, root, signer_key, key_container, result, error);
done:
    if (info.Subject.pbData) LocalFree(info.Subject.pbData);
    for (i = 0; i < ext_count; ++i) if (extensions[i].Value.pbData) LocalFree(extensions[i].Value.pbData);
    free(public_key);
    if (subject_key) CryptReleaseContext(subject_key, 0);
    if (signer_key) CryptReleaseContext(signer_key, 0);
    return ok;
}

BOOL crypto_renew_root(const Profile *root, PCCERT_CONTEXT *result, WCHAR *error)
{
    HCRYPTPROV signer = 0;
    BOOL ok;
    *result = NULL;
    if (!key_open(root->container, &signer, error)) return FALSE;
    ok = sign_certificate(root->cert->pCertInfo, NULL, signer, root->container, result, error);
    CryptReleaseContext(signer, 0);
    return ok;
}

BOOL crypto_private_pem(const WCHAR *container, Buffer *out, WCHAR *error)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    Buffer blob = {0};
    CRYPT_DATA_BLOB rsa = {0}, pkcs8 = {0};
    CRYPT_PRIVATE_KEY_INFO info;
    BYTE null_der[] = { 0x05, 0x00 };
    BOOL ok = FALSE;
    memset(out, 0, sizeof(*out));
    if (!key_open(container, &prov, error)) return FALSE;
    if (!CryptGetUserKey(prov, AT_KEYEXCHANGE, &key) || !CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, NULL, &blob.size)) {
        win_fail(error, L"Cannot export the private key."); goto done;
    }
    blob.data = (BYTE *)malloc(blob.size);
    if (!blob.data) { fail(error, L"Out of memory."); goto done; }
    if (!CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, blob.data, &blob.size)) { win_fail(error, L"Cannot export the private key."); goto done; }
    if (!encode(PKCS_RSA_PRIVATE_KEY, blob.data, &rsa, error)) goto done;
    memset(&info, 0, sizeof(info));
    info.Algorithm.pszObjId = szOID_RSA_RSA;
    info.Algorithm.Parameters.pbData = null_der; info.Algorithm.Parameters.cbData = sizeof(null_der);
    info.PrivateKey = rsa;
    if (!encode(PKCS_PRIVATE_KEY_INFO, &info, &pkcs8, error)) goto done;
    ok = pem_encode(pkcs8.pbData, pkcs8.cbData, "PRIVATE KEY", out, error);
done:
    buffer_free(&blob, TRUE);
    if (rsa.pbData) { SecureZeroMemory(rsa.pbData, rsa.cbData); LocalFree(rsa.pbData); }
    if (pkcs8.pbData) { SecureZeroMemory(pkcs8.pbData, pkcs8.cbData); LocalFree(pkcs8.pbData); }
    if (key) CryptDestroyKey(key);
    if (prov) CryptReleaseContext(prov, 0);
    return ok;
}
