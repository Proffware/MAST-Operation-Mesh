"""Ephemeral EC P-256 PKI generator for isolated MASSPORTAL E2E clusters."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True)
class PkiBundle:
    """Paths to generated CA and leaf certificates/keys."""

    out_dir: Path
    ca_cert: Path
    ca_key: Path
    master_cert: Path
    master_key: Path
    node_cert: Path
    node_key: Path
    client_cert: Path
    client_key: Path


def _write_key_and_cert(
    key_path: Path,
    cert_path: Path,
    private_key: ec.EllipticCurvePrivateKey,
    certificate: x509.Certificate,
) -> None:
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_path.write_bytes(key_pem)
    cert_path.write_bytes(cert_pem)


def _issue_leaf_cert(
    *,
    common_name: str,
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    san_entries: list[x509.GeneralName],
    now: datetime,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MASSPORTAL E2E"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    leaf_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return leaf_key, leaf_cert


def generate_test_pki(
    out_dir: Path,
    extra_dns: list[str] | None = None,
    extra_ips: list[str] | None = None,
    node_cn: str = "e2e-node-01",
) -> PkiBundle:
    """Generate an ephemeral EC P-256 CA and signed leaf certs for master, node, and client."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MASSPORTAL E2E"),
            x509.NameAttribute(NameOID.COMMON_NAME, "MASSPORTAL E2E Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=10))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    dns_names = ["localhost", "mass-master", "mass-node"]
    if node_cn and node_cn not in dns_names:
        dns_names.append(node_cn)
    if extra_dns:
        for name in extra_dns:
            if name not in dns_names:
                dns_names.append(name)

    ip_addrs = ["127.0.0.1"]
    if extra_ips:
        for addr in extra_ips:
            if addr not in ip_addrs:
                ip_addrs.append(addr)

    san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in dns_names]
    san_entries.extend(x509.IPAddress(ipaddress.ip_address(addr)) for addr in ip_addrs)

    ca_cert_path = out_dir / "ca.crt"
    ca_key_path = out_dir / "ca.key"
    _write_key_and_cert(ca_key_path, ca_cert_path, ca_key, ca_cert)

    master_key, master_cert = _issue_leaf_cert(
        common_name="mass-master",
        ca_cert=ca_cert,
        ca_key=ca_key,
        san_entries=san_entries,
        now=now,
    )
    master_cert_path = out_dir / "master.crt"
    master_key_path = out_dir / "master.key"
    _write_key_and_cert(master_key_path, master_cert_path, master_key, master_cert)

    node_key, node_cert = _issue_leaf_cert(
        common_name=node_cn,
        ca_cert=ca_cert,
        ca_key=ca_key,
        san_entries=san_entries,
        now=now,
    )
    node_cert_path = out_dir / "node.crt"
    node_key_path = out_dir / "node.key"
    _write_key_and_cert(node_key_path, node_cert_path, node_key, node_cert)

    client_key, client_cert = _issue_leaf_cert(
        common_name="mass-e2e-client",
        ca_cert=ca_cert,
        ca_key=ca_key,
        san_entries=san_entries,
        now=now,
    )
    client_cert_path = out_dir / "client.crt"
    client_key_path = out_dir / "client.key"
    _write_key_and_cert(client_key_path, client_cert_path, client_key, client_cert)

    return PkiBundle(
        out_dir=out_dir,
        ca_cert=ca_cert_path,
        ca_key=ca_key_path,
        master_cert=master_cert_path,
        master_key=master_key_path,
        node_cert=node_cert_path,
        node_key=node_key_path,
        client_cert=client_cert_path,
        client_key=client_key_path,
    )
