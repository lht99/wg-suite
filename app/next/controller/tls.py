"""HTTPS for the web page. Uses custom-cert.pem and custom-key.pem when both exist."""
import datetime
import hashlib
import ipaddress
import os
import ssl

import suite
from wgenv import STATE

FOLDER = STATE / 'tls'


def create(address):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    FOLDER.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'WG Controller')])
    try:
        subject = x509.IPAddress(ipaddress.ip_address(address))
    except ValueError:
        subject = x509.DNSName(address or 'localhost')
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=820))
                   .add_extension(x509.SubjectAlternativeName([subject]), critical=False).sign(key, hashes.SHA256()))
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    data += certificate.public_bytes(serialization.Encoding.PEM)
    path, temporary = FOLDER / 'self-signed.pem', FOLDER / '.new.pem'
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
        f.write(data)
    suite.put_in_place(temporary, path)
    (FOLDER / 'address').write_text(address)


def expired(path):
    from cryptography import x509
    try:
        end = x509.load_pem_x509_certificate(path.read_bytes()).not_valid_after_utc
        return end - datetime.datetime.now(datetime.timezone.utc) < datetime.timedelta(days=30)
    except ValueError:
        return True


def context(address):
    """(context, SHA-256 fingerprint). Creates a certificate for this address when needed."""
    result = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    result.minimum_version = ssl.TLSVersion.TLSv1_2
    certificate, key = FOLDER / 'custom-cert.pem', FOLDER / 'custom-key.pem'
    if certificate.exists() and key.exists():
        result.load_cert_chain(certificate, key)
    else:
        certificate = FOLDER / 'self-signed.pem'
        if not certificate.exists() or (FOLDER / 'address').read_text() != address or expired(certificate):
            create(address)
        result.load_cert_chain(certificate)
    text = certificate.read_text()
    start = text.index('-----BEGIN CERTIFICATE-----')
    end = text.index('-----END CERTIFICATE-----', start) + len('-----END CERTIFICATE-----')
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(text[start:end])).hexdigest().upper()
    return result, ':'.join(digest[i:i + 2] for i in range(0, 64, 2))
