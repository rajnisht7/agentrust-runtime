"""This machine's TPM (trace-spec docs/rfcs/tpm-attestation.md): an attestation
key made in it and enrolled once, and a quote over each run's contract as the
run starts. Driven through tpm2-tools; nothing is written into the TPM itself:
the endorsement key is made again from its template each time, and the
attestation key is kept as a blob only this TPM can load.

Kept in ``<config>/tpm/``: ``ak.pub``, ``ak.priv``, ``enrollment.json``, and
``pending.json`` while an enrollment waits for a passkey's signature.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from typing import Any

import httpx

from agentrust_trace import tpm as attestation

DIR = "tpm"
DEVICE = "/dev/tpmrm0"
#: The NV indices of an EK certificate (TCG EK Credential Profile): ECC P-256 first.
EK_CERT_INDICES = ("0x01c0000a", "0x01c00002")
#: Where some makers (Intel PTT) keep the EK certificate's issuers, DER one after another.
EK_CHAIN_INDEX = "0x01c00100"
PCR_LIST = "sha256:0,1,2,3,4,5,6,7"
TIMEOUT = 30.0
#: At most this many issuers fetched from the certificates' AIA addresses.
MAX_FETCHED = 6


class TpmError(RuntimeError):
    """The TPM could not be used as asked."""


def folder(config: pathlib.Path) -> pathlib.Path:
    return config / DIR


def unavailable() -> str | None:
    """Why this machine's TPM cannot be used, or None."""
    if shutil.which("tpm2_quote") is None:
        return "tpm2-tools is not installed"
    if not os.path.exists(DEVICE):
        return f"no TPM here ({DEVICE} is missing)"
    if not os.access(DEVICE, os.R_OK | os.W_OK):
        return f"{DEVICE} cannot be opened by this user (add it to the tss group)"
    return None


@contextlib.contextmanager
def _exclusive() -> Iterator[None]:
    """The TPM to this process alone, while a sequence of its commands runs: a
    firmware TPM holds few objects and sessions at once, so two runs starting
    together would make each other's commands fail. One lock for every
    AgenTrust process of this user."""
    path = pathlib.Path(tempfile.gettempdir()) / f"agentrust-tpm-{os.getuid()}.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


#: TPM response codes that mean "busy now, ask again" (TPM 2.0 part 2, 6.6.3):
#: TPM_RC_RETRY, TPM_RC_YIELDED, TPM_RC_CANCELED, TPM_RC_TESTING, TPM_RC_NV_RATE.
_TRY_AGAIN = ("0x922", "0x908", "0x909", "0x90a", "0x920")


def _tool(*argv: str, cwd: pathlib.Path) -> str:
    for attempt in range(4):
        try:
            done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                                  timeout=TIMEOUT, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise TpmError(f"{argv[0]}: {exc}") from exc
        if done.returncode == 0:
            return done.stdout
        said = done.stderr.lower()
        if attempt < 3 and any(code in said for code in _TRY_AGAIN):
            time.sleep(0.25 * (attempt + 1))  # the TPM asked to be asked again
            continue
        lines = done.stderr.strip().splitlines() or ["failed"]
        # The TPM's own answer (an ERROR line with its response code), when it gave one.
        coded = next((ln for ln in lines if "0x" in ln and "rc" in ln.lower()), None)
        raise TpmError(f"{argv[0]}: {coded or lines[-1]}")
    raise TpmError(f"{argv[0]}: the TPM stayed busy")


def _flush(cwd: pathlib.Path) -> None:
    subprocess.run(["tpm2_flushcontext", "-t"], cwd=cwd, capture_output=True, timeout=TIMEOUT,
                   check=False)


def _ek(cwd: pathlib.Path) -> None:
    """The endorsement key (ECC), made again from its template: ek.ctx, ek.pem."""
    _tool("tpm2_createek", "-c", "ek.ctx", "-G", "ecc", "-u", "ek.pem", "-f", "pem", cwd=cwd)


def _under_ek(cwd: pathlib.Path, *argv: str) -> str:
    """A command using the EK as a parent: its policy (the endorsement
    hierarchy's secret) satisfied in a session."""
    _tool("tpm2_startauthsession", "--policy-session", "-S", "session.ctx", cwd=cwd)
    try:
        _tool("tpm2_policysecret", "-S", "session.ctx", "-c", "e", cwd=cwd)
        return _tool(*argv, "session:session.ctx", cwd=cwd)
    finally:
        subprocess.run(["tpm2_flushcontext", "session.ctx"], cwd=cwd, capture_output=True,
                       timeout=TIMEOUT, check=False)


def _pcrs(cwd: pathlib.Path) -> dict[str, str]:
    out = _tool("tpm2_pcrread", PCR_LIST, cwd=cwd)
    values: dict[str, str] = {}
    for line in out.splitlines():
        index, _, value = line.strip().partition(":")
        if index.strip().isdigit() and value.strip().lower().startswith("0x"):
            values[str(int(index))] = value.strip().lower()[2:]
    if set(values) != {str(i) for i in range(8)}:
        raise TpmError("the SHA-256 PCRs 0 to 7 could not be read")
    return values


def _nv(index: str, cwd: pathlib.Path) -> bytes | None:
    try:
        _tool("tpm2_nvread", index, "-o", "nv.bin", cwd=cwd)
    except TpmError:
        return None
    return (cwd / "nv.bin").read_bytes()


def _split_der(data: bytes) -> list[bytes]:
    """Certificates written one after another (a NV index's), each DER."""
    out, at = [], 0
    while at + 2 <= len(data) and data[at] == 0x30:
        first = data[at + 1]
        if first < 0x80:
            size, head = first, 2
        else:
            n = first & 0x7F
            size, head = int.from_bytes(data[at + 2:at + 2 + n], "big"), 2 + n
        out.append(data[at:at + head + size])
        at += head + size
    return out


def _aia(der: bytes) -> str | None:
    """A certificate's CA Issuers address (https only), if it has one."""
    from cryptography import x509
    from cryptography.x509.oid import AuthorityInformationAccessOID

    try:
        cert = x509.load_der_x509_certificate(der)
        access = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except (ValueError, x509.ExtensionNotFound):
        return None
    for item in access:
        if (item.access_method == AuthorityInformationAccessOID.CA_ISSUERS
                and isinstance(item.access_location, x509.UniformResourceIdentifier)
                and item.access_location.value.startswith("https://")):
            return str(item.access_location.value)
    return None


def _chain(ek_cert: bytes, pool: list[bytes], roots: list[str]) -> list[bytes]:
    """The EK certificate's issuers, nearest first, up to a root of *roots*: from
    *pool* (what the TPM keeps) and, past it, fetched from AIA addresses."""
    cert = attestation._Cert
    root_subjects = {cert(attestation._pem_or_der(r)).subject for r in roots}
    by_subject = {cert(c).subject: c for c in pool}
    chain: list[bytes] = []
    current, fetched = ek_cert, 0
    while cert(current).issuer not in root_subjects:
        issuer = by_subject.get(cert(current).issuer)
        if issuer is None:
            address = _aia(current)
            if address is None or fetched >= MAX_FETCHED:
                raise TpmError("the EK certificate's issuers could not all be found")
            fetched += 1
            try:
                got = httpx.get(address, timeout=TIMEOUT, follow_redirects=True)
            except httpx.HTTPError as exc:
                raise TpmError(f"an issuer could not be fetched from {address}: {exc}") from exc
            if got.status_code != 200 or len(got.content) > 64 * 1024:
                raise TpmError(f"an issuer could not be fetched from {address}")
            issuer = got.content
        if issuer in chain or len(chain) >= 8:
            raise TpmError("the EK certificate's issuers go round in a loop")
        chain.append(issuer)
        current = issuer
    return chain


def _write(path: pathlib.Path, data: bytes | str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = data.encode() if isinstance(data, str) else data
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        os.chmod(name, mode)
        os.replace(name, path)
    except BaseException:
        pathlib.Path(name).unlink(missing_ok=True)
        raise


def prepare(config: pathlib.Path, roots: list[str] | None = None) -> dict[str, Any]:
    """Make the attestation key (in the TPM, under its EK), check it is there by
    the TPM's own credential activation, gather the EK's certificate chain and
    the boot state: the enrollment's statement, kept as pending until signed."""
    if (why := unavailable()) is not None:
        raise TpmError(why)
    roots = roots if roots is not None else attestation.known_roots()
    here = folder(config)
    with tempfile.TemporaryDirectory(prefix="agentrust-tpm-") as work, _exclusive():
        cwd = pathlib.Path(work)
        try:
            _ek(cwd)
            _tool("tpm2_createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "ecc", "-g", "sha256",
                  "-s", "ecdsa", "-u", "ak.pub", "-r", "ak.priv", "-n", "ak.name", cwd=cwd)
            _flush(cwd)
            # The TPM gives a secret wrapped to its EK for this AK's name back only if
            # both are in it.
            secret = os.urandom(32)
            (cwd / "secret.bin").write_bytes(secret)
            _tool("tpm2_makecredential", "-T", "none", "-u", "ek.pem", "-G", "ecc",
                  "-s", "secret.bin", "-n", (cwd / "ak.name").read_bytes().hex(),
                  "-o", "cred.blob", cwd=cwd)
            _under_ek(cwd, "tpm2_activatecredential", "-c", "ak.ctx", "-C", "ek.ctx",
                      "-i", "cred.blob", "-o", "got.bin", "-P")
            if (cwd / "got.bin").read_bytes() != secret:
                raise TpmError("the attestation key is not in this TPM")
            ek_cert = next((c for c in (_nv(i, cwd) for i in EK_CERT_INDICES) if c), None)
            if ek_cert is None:
                raise TpmError("this TPM keeps no EK certificate")
            chain = _chain(ek_cert, _split_der(_nv(EK_CHAIN_INDEX, cwd) or b""), roots)
            pcrs = _pcrs(cwd)
        finally:
            _flush(cwd)
        public = (cwd / "ak.pub").read_bytes()
        _write(here / "ak.pub", public)
        _write(here / "ak.priv", (cwd / "ak.priv").read_bytes())
    statement = {"v": attestation.VERSION,
                 "ek": {"cert": base64.b64encode(ek_cert).decode(),
                        "chain": [base64.b64encode(c).decode() for c in chain]},
                 "ak": {"public": base64.b64encode(public[2:]).decode()},  # TPM2B -> TPMT
                 "pcrs": {"bank": "sha256", "values": pcrs}, "at": int(time.time() * 1000)}
    _write(here / "pending.json", json.dumps(statement) + "\n")
    return statement


def pending(config: pathlib.Path) -> dict[str, Any] | None:
    try:
        found = json.loads((folder(config) / "pending.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def finish(config: pathlib.Path, by: dict[str, Any]) -> dict[str, Any]:
    """The pending enrollment, signed by *by*, kept as this machine's enrollment."""
    statement = pending(config)
    if statement is None:
        raise TpmError("no enrollment is waiting: `agentrust tpm enroll` first")
    enrollment = {**statement, "by": by}
    _write(folder(config) / "enrollment.json", json.dumps(enrollment, indent=1) + "\n")
    (folder(config) / "pending.json").unlink(missing_ok=True)
    return enrollment


def enrolled(config: pathlib.Path) -> dict[str, Any] | None:
    try:
        found = json.loads((folder(config) / "enrollment.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def forget(config: pathlib.Path) -> bool:
    here = folder(config)
    gone = False
    for name in ("enrollment.json", "pending.json", "ak.pub", "ak.priv"):
        if (here / name).exists():
            (here / name).unlink()
            gone = True
    return gone


def quote(config: pathlib.Path, contract: dict[str, Any]) -> dict[str, Any]:
    """This run's attestation: the TPM's quote over *contract*, with the enrollment."""
    enrollment = enrolled(config)
    if enrollment is None:
        raise TpmError("this machine's TPM is not enrolled")
    if (why := unavailable()) is not None:
        raise TpmError(why)
    here = folder(config)
    binding = attestation.attestation_binding(contract)
    with tempfile.TemporaryDirectory(prefix="agentrust-tpm-") as work, _exclusive():
        cwd = pathlib.Path(work)
        shutil.copy(here / "ak.pub", cwd / "ak.pub")
        shutil.copy(here / "ak.priv", cwd / "ak.priv")
        try:
            _ek(cwd)
            _under_ek(cwd, "tpm2_load", "-C", "ek.ctx", "-u", "ak.pub", "-r", "ak.priv",
                      "-c", "ak.ctx", "-P")
            pcrs = _pcrs(cwd)
            _tool("tpm2_quote", "-c", "ak.ctx", "-l", PCR_LIST, "-q", binding.hex(),
                  "-m", "quote.msg", "-s", "quote.sig", "-o", "quote.pcrs", "-g", "sha256",
                  cwd=cwd)
            if _pcrs(cwd) != pcrs:
                raise TpmError("the boot state changed while it was quoted")
        finally:
            _flush(cwd)
        return {"v": attestation.VERSION, "enrollment": enrollment,
                "quote": {"attest": base64.b64encode((cwd / "quote.msg").read_bytes()).decode(),
                          "signature": base64.b64encode((cwd / "quote.sig").read_bytes()).decode(),
                          "pcrs": pcrs}}


def guarded(config: pathlib.Path) -> list[pathlib.Path]:
    """What a watched agent may not read: the attestation key's blobs, the
    enrollment, and the TPM itself (with them it could quote any contract)."""
    here = folder(config)
    return [here / "ak.pub", here / "ak.priv", here / "enrollment.json", here / "pending.json",
            pathlib.Path(DEVICE), pathlib.Path("/dev/tpm0")]


def attester(config: pathlib.Path) -> Any:
    """What quotes each run's contract when this machine's TPM is enrolled, else None."""
    if enrolled(config) is None:
        return None
    return lambda contract: quote(config, contract)


# ---- Enrollment by another machine ------------------------------------------
# The challenge run by a machine that does not trust this one (docs/rfcs/
# tpm-attestation.md section 2): it checks the EK's chain, wraps a secret to the
# EK for the AK's name, and signs the enrollment only if this TPM gives it back.


def ak_name(statement: dict[str, Any]) -> bytes:
    """The AK's TPM name (SHA-256): its name algorithm, then the digest of its TPMT_PUBLIC."""
    import hashlib

    return bytes.fromhex("000b") + hashlib.sha256(
        base64.b64decode(statement["ak"]["public"])).digest()


def check_statement(statement: dict[str, Any], roots: list[str] | None = None) -> None:
    """Raise TpmError unless the statement's EK chains to a known root and its AK
    is one that stays in the TPM (as the verifiers check them)."""
    trusted = attestation._roots(roots if roots is not None else attestation.known_roots())
    try:
        holds = attestation._chain_holds(statement["ek"], trusted, statement["at"])
        attestation._ak(base64.b64decode(statement["ak"]["public"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise TpmError(f"not an enrollment statement: {exc}") from exc
    if not holds:
        raise TpmError("its EK certificate does not chain to a TPM maker's root")


def make_credential(statement: dict[str, Any], secret: bytes) -> bytes:
    """The secret wrapped to the statement's EK for its AK's name (TPM2_MakeCredential,
    done in software by tpm2-tools: no TPM is needed for it)."""
    from cryptography.hazmat.primitives import serialization

    if shutil.which("tpm2_makecredential") is None:
        raise TpmError("tpm2-tools is not installed here (tpm2_makecredential)")
    cert = attestation._Cert(base64.b64decode(statement["ek"]["cert"]))
    pem = serialization.load_der_public_key(cert.spki).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with tempfile.TemporaryDirectory(prefix="agentrust-tpm-") as work:
        cwd = pathlib.Path(work)
        (cwd / "ek.pem").write_bytes(pem)
        (cwd / "secret.bin").write_bytes(secret)
        _tool("tpm2_makecredential", "-T", "none", "-u", "ek.pem", "-G", "ecc",
              "-s", "secret.bin", "-n", ak_name(statement).hex(), "-o", "cred.blob", cwd=cwd)
        return (cwd / "cred.blob").read_bytes()


def activate(config: pathlib.Path, blob: bytes) -> bytes:
    """What this TPM gives back from a credential wrapped to its EK for the
    pending AK's name: the secret, only if both are in it."""
    if pending(config) is None:
        raise TpmError("no enrollment is waiting")
    here = folder(config)
    with tempfile.TemporaryDirectory(prefix="agentrust-tpm-") as work, _exclusive():
        cwd = pathlib.Path(work)
        shutil.copy(here / "ak.pub", cwd / "ak.pub")
        shutil.copy(here / "ak.priv", cwd / "ak.priv")
        (cwd / "cred.blob").write_bytes(blob)
        try:
            _ek(cwd)
            _under_ek(cwd, "tpm2_load", "-C", "ek.ctx", "-u", "ak.pub", "-r", "ak.priv",
                      "-c", "ak.ctx", "-P")
            _under_ek(cwd, "tpm2_activatecredential", "-c", "ak.ctx", "-C", "ek.ctx",
                      "-i", "cred.blob", "-o", "got.bin", "-P")
        finally:
            _flush(cwd)
        return (cwd / "got.bin").read_bytes()


def finish_by_machine(config: pathlib.Path, by: dict[str, Any]) -> dict[str, Any]:
    """The pending enrollment, signed by another machine's key (checked here
    before it is kept)."""
    import rfc8785
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    statement = pending(config)
    if statement is None:
        raise TpmError("no enrollment is waiting")
    try:
        if by.get("kind") != "machine":
            raise ValueError("not a machine's signature")
        x, sig = by["key"]["x"], by["sig"]
        public = Ed25519PublicKey.from_public_bytes(
            base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
        public.verify(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)),
                      rfc8785.dumps(statement))
    except (InvalidSignature, ValueError, KeyError, TypeError) as exc:
        raise TpmError(f"the other machine's signature does not hold: {exc}") from exc
    return finish(config, by)


def sign_as_machine(statement: dict[str, Any], key: Any) -> dict[str, Any]:
    """This machine's signature over another's enrollment: ``by`` of kind machine."""
    import rfc8785
    from cryptography.hazmat.primitives import serialization

    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    return {"kind": "machine", "key": {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)},
            "sig": b64url(key.sign(rfc8785.dumps(statement)))}
