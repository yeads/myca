"""Independently verify the application's exported PEM certificate and key files."""
import datetime
import ipaddress
import pathlib
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

with tempfile.TemporaryDirectory() as tmp:
    directory = pathlib.Path(tmp)
    subprocess.run([sys.argv[1], "--export", tmp], check=True)
    assert {p.name for p in directory.iterdir()} == {
        "Certificate authority.myca", "Copy.myca", "root.crt", "mysite.crt", "mysite.key", "gateway.crt", "gateway.key"}
    root, site, edited = [x509.load_pem_x509_certificate((directory / f).read_bytes())
                          for f in ("root.crt", "mysite.crt", "gateway.crt")]
    for cert in (root, site, edited):
        root.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
    assert root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert root.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == "R&D, 研发 Root"
    assert root.subject == root.issuer == site.issuer == edited.issuer
    issued = root.not_valid_before_utc
    expected_day = 28 if (issued.month, issued.day) == (2, 29) else issued.day
    assert root.not_valid_after_utc == issued.replace(year=issued.year + 10, day=expected_day)
    assert abs(datetime.datetime.now(datetime.timezone.utc) - issued) < datetime.timedelta(minutes=5)
    assert not site.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in site.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert site.not_valid_after_utc - site.not_valid_before_utc == datetime.timedelta(days=30)
    san = site.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["example.com", "*.example.com"]
    assert san.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")]
    pem = (directory / "mysite.key").read_bytes()
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    key = serialization.load_pem_private_key(pem, password=None)
    assert key.public_key().public_numbers() == site.public_key().public_numbers()
    assert (directory / "gateway.key").read_bytes() == pem
    assert edited.public_key().public_numbers() == key.public_key().public_numbers()
    assert edited.serial_number != site.serial_number
    assert edited.not_valid_after_utc - edited.not_valid_before_utc == datetime.timedelta(days=30)
    assert edited.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == "gateway.example.com"
    updated_san = edited.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert updated_san.get_values_for_type(x509.DNSName) == ["gateway.example.com", "*.gateway.example.com"]
    assert updated_san.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address("192.0.2.5")]
print("PASS: PEM filenames, certificate signatures, validity, SANs and matching PKCS#8 key")
