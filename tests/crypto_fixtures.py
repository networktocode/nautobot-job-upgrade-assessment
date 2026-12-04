"""Shared fixtures for the crypto-posture tests (no network, no subprocess)."""

import base64
import datetime
import importlib.util
import types
import unittest

NOW = datetime.datetime(2026, 12, 3, tzinfo=datetime.timezone.utc)

# Self-signed RSA-1024 / SHA-1 certificate (CN=weak-idp.example.com), as a
# SAML ``x509cert`` would carry it (base64 DER, no PEM armour). Generated once
# with ``openssl req -x509 -sha1 -newkey rsa:1024`` because current
# ``cryptography`` releases refuse to sign with SHA-1. Public material only.
WEAK_SHA1_RSA1024_DER_B64 = (
    "MIICGjCCAYOgAwIBAgIURutVcI59D6gtVWTDSjC10H6fXK4wDQYJKoZIhvcNAQEFBQAwHzEdMBsG"
    "A1UEAwwUd2Vhay1pZHAuZXhhbXBsZS5jb20wHhcNMjYxMjAzMjAzNzE5WhcNMzYxMTMwMjAzNzE5"
    "WjAfMR0wGwYDVQQDDBR3ZWFrLWlkcC5leGFtcGxlLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw"
    "gYkCgYEAsoOEPNhSRYFDrxP/txdmelVP+W5jfn3qpSLhGlQ6nZqfzjjm8rtJ6mSPSVFtazJGIkW8"
    "dmq0gvq6XHPiOprZUuZARjDFQIscFsigPjVGxAa+oVZpb+YF4KEVf2+XbBMeE8Ls762Hnf8c66CB"
    "46rWfiu0S0PX8wCczoKHliSdoRUCAwEAAaNTMFEwHQYDVR0OBBYEFA+Sk9HQJkrPoeqSU8ImUmYT"
    "rzYAMB8GA1UdIwQYMBaAFA+Sk9HQJkrPoeqSU8ImUmYTrzYAMA8GA1UdEwEB/wQFMAMBAf8wDQYJ"
    "KoZIhvcNAQEFBQADgYEAbewd+9A69HVXktS/heDIf7WeIVH41T0mDA0MyZDeoHB1OoqXtRiqg/Kj"
    "UKgldynPHPvdqIqpEuq1EkHrUTHVta38ddObAzaL2GAI81mey97ixc5YJxIMNQ0CEAxVWqKHWsWg"
    "Zp2z41qm0gvUBCZVXJ6BF95FcUAeTHvO7tGdjxI="
)

# Nautobot always ships ``cryptography``; a bare checkout may not have it.
requires_cryptography = unittest.skipUnless(
    importlib.util.find_spec("cryptography"), "needs the cryptography package"
)


def make_cert(key_size=2048, days_valid=365, ec=False):
    """Return (pem, base64_der) for a throwaway self-signed certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec as ec_mod
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = (
        ec_mod.generate_private_key(ec_mod.SECP256R1())
        if ec
        else rsa.generate_private_key(65537, key_size)
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - datetime.timedelta(days=400))
        .not_valid_after(NOW + datetime.timedelta(days=days_valid))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    der_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    return pem, der_b64


class FakeRunner:
    """Stand-in for ``subprocess.run``; picks a response by argv content."""

    def __init__(self, routes, default=("", 1)):
        self.routes = routes  # list of (predicate(argv) -> bool, (output, rc))
        self.default = default
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        assert isinstance(cmd, list), "must never use a shell string"
        for predicate, (output, rc) in self.routes:
            if predicate(cmd):
                if isinstance(output, Exception):
                    raise output
                return types.SimpleNamespace(
                    returncode=rc, stdout=b"", stderr=output.encode()
                )
        output, rc = self.default
        return types.SimpleNamespace(returncode=rc, stdout=b"", stderr=output.encode())


def has(*tokens):
    return lambda cmd: all(t in cmd for t in tokens)


def local_runner(
    openssl_version="OpenSSL 3.5.1 1 Jul 2025", policy="DEFAULT", kem=True, extra=None
):
    """Runner answering the local version/policy commands (plus ``extra``)."""
    routes = list(extra or [])
    routes += [
        (has("openssl", "version"), (openssl_version + "\n", 0)),
        (
            has("openssl", "list", "-kem-algorithms"),
            ("{ ML-KEM-768, MLKEM768 } @ default\n" if kem else "RSA\n", 0),
        ),
        (has("update-crypto-policies", "--show"), (policy + "\n", 0)),
        (has("ssh", "-V"), ("OpenSSH_9.9p1, OpenSSL 3.5.1 1 Jul 2025\n", 0)),
        (
            has("ssh", "-Q", "kex"),
            ("curve25519-sha256\nmlkem768x25519-sha256\nsntrup761x25519-sha512\n", 0),
        ),
    ]
    return FakeRunner(routes)


def read_file_factory(
    os_release='ID="rhel"\nVERSION_ID="9.8"\nPRETTY_NAME="Red Hat Enterprise Linux 9.8"',
    fips="0",
):
    def _read(path):
        return {
            "/etc/os-release": os_release,
            "/proc/sys/crypto/fips_enabled": fips,
        }.get(path)

    return _read


class _Objects:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return list(self._rows)


def get_model_factory(models):
    def _get_model(app_label, model_name):
        rows = models.get(model_name)
        if rows is None:
            return None
        return types.SimpleNamespace(objects=_Objects(rows))

    return _get_model


def rules_of(rec):
    return {f["rule"] for f in rec["flags"]}
