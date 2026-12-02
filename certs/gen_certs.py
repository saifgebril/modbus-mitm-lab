"""Generate the lab CA and leaf certificates for the mutual-TLS Modbus evaluation.

Writes into the current directory: ca, plc (server), hmi (client) and rogue
(self-signed, CN=hmi, not issued by the CA). EC P-256, 2-year validity.
"""
import datetime
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALID = datetime.timedelta(days=730)


def name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CPS Lab"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def write(stem: str, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> None:
    with open(f"{stem}.key", "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    with open(f"{stem}.crt", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def build(cn, key, issuer_name, signer, *, ca=False, eku=None, san=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + VALID)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(signer, hashes.SHA256())


def main() -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = build("CPS Lab CA", ca_key, name("CPS Lab CA"), ca_key, ca=True)
    write("ca", ca_key, ca_cert)

    plc_key = ec.generate_private_key(ec.SECP256R1())
    plc_cert = build(
        "plc", plc_key, ca_cert.subject, ca_key,
        eku=ExtendedKeyUsageOID.SERVER_AUTH,
        san=[x509.DNSName("plc"), x509.IPAddress(ipaddress.ip_address("172.30.0.20"))],
    )
    write("plc", plc_key, plc_cert)

    hmi_key = ec.generate_private_key(ec.SECP256R1())
    hmi_cert = build("hmi", hmi_key, ca_cert.subject, ca_key, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
    write("hmi", hmi_key, hmi_cert)

    rogue_key = ec.generate_private_key(ec.SECP256R1())
    rogue_cert = build("hmi", rogue_key, name("hmi"), rogue_key, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
    write("rogue", rogue_key, rogue_cert)


if __name__ == "__main__":
    main()
