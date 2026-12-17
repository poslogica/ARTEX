#!/usr/bin/env python3
"""Generate a self-signed TLS certificate for an internal nginx HTTPS front end.

The certificate and its private key are written to the git-ignored certs/
directory (also excluded from the Docker build context). This deliberately
creates one self-signed leaf certificate: a browser shows its normal warning
once and the operator can choose to proceed. The script only needs Python's
standard library plus an OpenSSL command and works on Linux, macOS and Windows.

Examples:
    python3 scripts/generate_tls_cert.py --host artex.internal
    python3 scripts/generate_tls_cert.py --host artex.internal --ip 192.168.1.50
    python3 scripts/generate_tls_cert.py --host localhost --host artex.lan \
        --ip 127.0.0.1 --ip 192.168.1.50 --force

The generated files are not a replacement for a publicly trusted certificate;
do not commit them or include them in a Docker image.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = ROOT / "certs"
CERT_FILE = "artex-selfsigned.crt"
KEY_FILE = "artex-selfsigned.key"
DEFAULT_DAYS = 365

# A DNS SAN label: alphanumerics at both ends, hyphens inside, max 63 bytes.
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def _valid_host(host: str) -> bool:
    """Return whether host is an acceptable DNS name or wildcard SAN value."""
    name = host
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    if not name or len(host) > 253 or ".." in name:
        return False
    return all(_LABEL.fullmatch(label) for label in name.split("."))


def _normalise_host(value: str) -> str:
    host = value.strip().rstrip(".")
    if host.lower().startswith("*."):
        host = "*." + host[2:]
    if not _valid_host(host):
        raise argparse.ArgumentTypeError(
            f"invalid DNS host {value!r}; use a hostname such as artex.internal "
            "(wildcards must be a leading '*.' only)"
        )
    return host


def _normalise_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid IP address {value!r}") from exc


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _default_names() -> tuple[list[str], list[str]]:
    """Names used when the operator does not pass --host/--ip."""
    hosts = ["localhost"]
    try:
        hostname = socket.gethostname().strip().rstrip(".")
        if hostname and _valid_host(hostname) and hostname.lower() not in ("localhost",):
            hosts.append(hostname)
    except OSError:
        pass
    return hosts, ["127.0.0.1", "::1"]


def _find_openssl(explicit: str | None) -> str:
    value = explicit or os.environ.get("ARTEX_OPENSSL", "")
    if value:
        found = shutil.which(value) or (value if Path(value).is_file() else None)
        if found:
            return str(found)
        raise SystemExit(
            f"OpenSSL executable not found: {value!r} "
            "(set ARTEX_OPENSSL or pass --openssl with its path)"
        )
    found = shutil.which("openssl")
    if found:
        return found
    if os.name == "nt":
        roots = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")]
        candidates = [
            Path(root) / "Git" / "usr" / "bin" / "openssl.exe"
            for root in roots if root
        ] + [
            Path(root) / "OpenSSL-Win64" / "bin" / "openssl.exe"
            for root in roots if root
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    raise SystemExit(
        "OpenSSL was not found on PATH. Install OpenSSL (on Windows, Git for "
        "Windows includes it) or set ARTEX_OPENSSL / --openssl to its executable."
    )


def _openssl_config(cn: str, hosts: list[str], ips: list[str]) -> str:
    lines = [
        "[req]",
        "distinguished_name = req_distinguished_name",
        "x509_extensions = v3_ext",
        "prompt = no",
        "",
        "[req_distinguished_name]",
        f"CN = {cn}",
        "",
        "[v3_ext]",
        "basicConstraints = critical, CA:FALSE",
        "keyUsage = critical, digitalSignature, keyEncipherment",
        "extendedKeyUsage = serverAuth",
        "subjectAltName = @alt_names",
        "",
        "[alt_names]",
    ]
    for index, host in enumerate(hosts, 1):
        lines.append(f"DNS.{index} = {host}")
    for index, ip in enumerate(ips, 1):
        lines.append(f"IP.{index} = {ip}")
    return "\n".join(lines) + "\n"


def generate(
    hosts: list[str],
    ips: list[str],
    out_dir: Path,
    days: int,
    force: bool,
    openssl: str | None = None,
) -> tuple[Path, Path]:
    """Write CERT_FILE and KEY_FILE under out_dir and return their paths.

    Refuses to replace an existing pair unless force is true. The key is created
    inside a private temporary directory and moved into place only after OpenSSL
    succeeds, so a failed run never leaves a half-written certificate or key.
    """
    if days < 1 or days > 36500:
        raise SystemExit("--days must be between 1 and 36500")
    cert_path = out_dir / CERT_FILE
    key_path = out_dir / KEY_FILE
    if not force and (cert_path.exists() or key_path.exists()):
        raise SystemExit(
            f"refusing to overwrite {cert_path} / {key_path}; pass --force to replace them"
        )
    openssl_bin = _find_openssl(openssl)
    cn = hosts[0] if hosts else ips[0]
    config = _openssl_config(cn, hosts, ips)

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".artex-tls-", dir=out_dir) as tmp:
        tmp_dir = Path(tmp)
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass  # Windows has no POSIX mode; the temporary directory is still private to the user.
        conf_path = tmp_dir / "openssl.cnf"
        cert_tmp = tmp_dir / "cert.pem"
        key_tmp = tmp_dir / "key.pem"
        conf_path.write_text(config, encoding="utf-8")
        cmd = [
            openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-sha256",
            "-nodes", "-days", str(days), "-config", str(conf_path),
            "-keyout", str(key_tmp), "-out", str(cert_tmp),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise SystemExit(f"OpenSSL failed ({result.returncode}):\n{detail}")
        if not cert_tmp.is_file() or not key_tmp.is_file():
            raise SystemExit("OpenSSL did not produce the expected certificate and key")

        try:
            os.chmod(key_tmp, 0o600)
            os.chmod(cert_tmp, 0o644)
        except OSError:
            pass  # Windows ACLs come from the user profile; POSIX permissions are set here.
        os.replace(cert_tmp, cert_path)
        os.replace(key_tmp, key_path)
    return cert_path, key_path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--host", action="append", type=_normalise_host, default=[], metavar="NAME",
        help="DNS name to put in the certificate SAN (repeatable; a leading '*.' is allowed)",
    )
    parser.add_argument(
        "--ip", action="append", type=_normalise_ip, default=[], metavar="ADDR",
        help="IP address to put in the certificate SAN (repeatable)",
    )
    parser.add_argument(
        "--out-dir", type=Path, default=DEFAULT_OUT_DIR, metavar="DIR",
        help=f"directory for {CERT_FILE} and {KEY_FILE} (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS, help="certificate lifetime in days (default: 365)")
    parser.add_argument("--force", action="store_true", help="replace an existing certificate and key")
    parser.add_argument("--openssl", metavar="PATH", help="path to the OpenSSL executable (also ARTEX_OPENSSL)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    hosts = _dedupe(args.host)
    ips = _dedupe(args.ip)
    if not hosts and not ips:
        hosts, ips = _default_names()
    if not hosts and not ips:
        raise SystemExit("at least one --host or --ip is required")
    cert_path, key_path = generate(hosts, ips, args.out_dir, args.days, args.force, args.openssl)
    print(f"Wrote {cert_path}")
    print(f"Wrote {key_path} (private key; keep it private and out of source control)")
    print("SANs: " + ", ".join([f"DNS:{host}" for host in hosts] + [f"IP:{ip}" for ip in ips]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
