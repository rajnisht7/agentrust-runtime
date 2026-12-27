"""Timestamps of the run ledger (timestamps.py), from a real RFC 3161 authority
run here by openssl: only the head's digest is sent, the token is checked
before it is kept, and a ledger rewritten after it was stamped is found."""

from __future__ import annotations

import contextlib
import datetime
import http.server
import json
import pathlib
import shutil
import subprocess
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agentrust_runtime import ledger as runs_ledger
from agentrust_runtime import timestamps as stamps

pytest.importorskip("rfc3161_client")
OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="needs openssl")


def _cert(name: str, key: Any, issuer: tuple[str, Any] | None, *, tsa: bool) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                         issuer[0] if issuer else name)]))
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=not tsa, path_length=None), critical=True))
    if tsa:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                                        critical=True)
    return builder.sign(issuer[1] if issuer else key, hashes.SHA256())


@contextlib.contextmanager
def running_authority(folder: pathlib.Path) -> Iterator[dict[str, Any]]:
    """A timestamp authority on 127.0.0.1 (openssl ts -reply), its root, and
    the queries it was sent; its files in *folder*."""
    folder.mkdir()
    root_key, tsa_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(
        ec.SECP256R1())
    root = _cert("Test Root", root_key, None, tsa=False)
    tsa = _cert("Test TSA", tsa_key, ("Test Root", root_key), tsa=True)
    pem = serialization.Encoding.PEM
    (folder / "root.pem").write_bytes(root.public_bytes(pem))
    (folder / "tsa.pem").write_bytes(tsa.public_bytes(pem))
    (folder / "tsa.key").write_bytes(tsa_key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (folder / "serial").write_text("01\n")
    (folder / "ts.cnf").write_text(
        "[tsa]\ndefault_tsa = t\n[t]\n"
        f"dir = {folder}\nserial = $dir/serial\nsigner_cert = $dir/tsa.pem\n"
        "signer_key = $dir/tsa.key\nsigner_digest = sha256\n"
        "default_policy = 1.2.3.4.1\ndigests = sha256, sha384, sha512\n"
        "accuracy = secs:1\ness_cert_id_alg = sha256\nordering = no\ntsa_name = no\n"
        "ess_cert_id_chain = no\n")
    queries: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 (the stdlib's name)
            query = self.rfile.read(int(self.headers["content-length"]))
            queries.append(query)
            answer = subprocess.run(
                [OPENSSL, "ts", "-reply", "-config", str(folder / "ts.cnf"), "-section", "t",
                 "-queryfile", "/dev/stdin"], input=query, capture_output=True, check=True)
            self.send_response(200)
            self.send_header("content-type", "application/timestamp-reply")
            self.send_header("content-length", str(len(answer.stdout)))
            self.end_headers()
            self.wfile.write(answer.stdout)

        def log_message(self, *_: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield {"url": f"http://127.0.0.1:{server.server_address[1]}/tsr",
               "root": (folder / "root.pem").read_text(), "queries": queries}
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def authority(tmp_path: pathlib.Path) -> Iterator[dict[str, Any]]:
    with running_authority(tmp_path / "tsa") as found:
        yield found


def _ledger(tmp_path: pathlib.Path) -> tuple[pathlib.Path, runs_ledger.Ledger]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    directory = tmp_path / "ledger"
    return directory, runs_ledger.Ledger(directory, Ed25519PrivateKey.generate())


def test_off_by_default_and_nothing_is_sent(tmp_path: pathlib.Path, authority) -> None:
    directory, book = _ledger(tmp_path)
    book.add("start", "sha256:" + "1" * 64, "a", contract="sha256:" + "a" * 64)
    assert stamps.settings(tmp_path / "config") is None
    assert stamps.stamp(directory, tmp_path / "config", force=True) is None
    assert authority["queries"] == []


def test_a_head_is_stamped_after_a_run_ends_and_held_to(tmp_path: pathlib.Path,
                                                        authority) -> None:
    config = tmp_path / "config"
    [fingerprint] = stamps.turn_on(config, authority["url"], authority["root"])
    assert len(fingerprint.split(":")) == 32
    assert (config / stamps.CONFIG).stat().st_mode & 0o777 == 0o600
    directory, book = _ledger(tmp_path)
    run = "sha256:" + "1" * 64
    book.add("start", run, "a", contract="sha256:" + "a" * 64)
    assert stamps.stamp(directory, config) is None  # no run ended yet: not due
    end = book.add("end", run, "a", end="sha256:" + "e" * 64,
                   tips={"cmcp": "sha256:" + "c" * 64})
    kept = stamps.stamp(directory, config)
    assert kept is not None and kept["head"]["seq"] == 1
    assert kept["head"]["digest"] == runs_ledger_digest(end)
    # Only the head's digest was sent: the query holds SHA-256 of its ASCII form.
    import hashlib

    assert hashlib.sha256(kept["head"]["digest"].encode()).digest() in authority["queries"][0]
    assert b'"name"' not in authority["queries"][0]
    # Not again within the hour, nor for the same head.
    assert stamps.stamp(directory, config) is None
    assert stamps.stamp(directory, config, force=True) is None
    entries, _ = runs_ledger.read_at(directory)
    [checked] = stamps.check(entries, stamps.read(directory), [authority["root"]])
    assert checked["state"] == "verified" and checked["time"] > 0
    # Rewritten after it was stamped (same key, another history): found.
    (directory / runs_ledger.FILE).unlink()
    book.add("start", "sha256:" + "2" * 64, "b", contract="sha256:" + "b" * 64)
    book.add("end", "sha256:" + "2" * 64, "b", end="sha256:" + "f" * 64,
             tips={"cmcp": "sha256:" + "c" * 64})
    entries, _ = runs_ledger.read_at(directory)
    [checked] = stamps.check(entries, stamps.read(directory), [authority["root"]])
    assert checked["state"] == "rewritten"


def test_a_token_from_another_authority_or_altered_is_not_taken(tmp_path: pathlib.Path,
                                                                authority) -> None:
    config = tmp_path / "config"
    other = _cert("Other Root", ec.generate_private_key(ec.SECP256R1()), None, tsa=False)
    stamps.turn_on(config, authority["url"], other.public_bytes(serialization.Encoding.PEM)
                   .decode())
    directory, book = _ledger(tmp_path)
    book.add("start", "sha256:" + "1" * 64, "a", contract="sha256:" + "a" * 64)
    with pytest.raises(stamps.TimestampError, match="does not verify"):
        stamps.stamp(directory, config, force=True)
    assert stamps.read(directory) == []  # nothing kept
    stamps.turn_on(config, authority["url"], authority["root"])  # now its real root too
    kept = stamps.stamp(directory, config, force=True)
    assert kept is not None
    # A kept token altered, or for another head: invalid.
    line = json.loads((directory / stamps.FILE).read_text())
    other_head = dict(line, head={"seq": 0, "digest": "sha256:" + "0" * 64})
    entries, _ = runs_ledger.read_at(directory)
    [checked] = stamps.check(entries, [other_head], [authority["root"]])
    assert checked["state"] == "invalid"
    assert stamps.check(entries, [line], None)[0]["state"] == "unchecked"


def test_the_agent_may_not_change_the_tokens(tmp_path: pathlib.Path) -> None:
    runs = tmp_path / "runs"
    kept = runs_ledger.guarded(runs, {"XDG_DATA_HOME": str(tmp_path / "data")})
    assert kept[-1].name == stamps.FILE


def runs_ledger_digest(entry: dict[str, Any]) -> str:
    from agentrust_trace.ledger import entry_digest

    return entry_digest(entry)
