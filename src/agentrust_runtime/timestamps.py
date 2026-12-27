"""Timestamps of the run ledger's head from an outside authority (RFC 3161;
trace-spec docs/rfcs/run-ledger.md, section 5.2). Opt-in, off by default.

Only a digest leaves the machine: the token's message is the head's digest
(``sha256:<hex>``, its ASCII form), so its imprint is SHA-256 of that. A token
proves the ledger held that head by the authority's time; a ledger that no
longer holds it was rewritten since, and no key this machine has can make a new
token for an earlier time.

Needs the ``timestamps`` extra (rfc3161-client).
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import tempfile
import time
from typing import Any

import httpx

from agentrust_trace.ledger import holds_to, verify_ledger

#: In the config directory: {"url": the authority, "roots": [its root
#: certificates, PEM]}; absent, timestamps are off.
CONFIG = "timestamps.json"
#: Beside the ledger: one token per line.
FILE = "timestamps.jsonl"
FREETSA = "https://freetsa.org/tsr"
FREETSA_ROOT = "https://freetsa.org/files/cacert.pem"
#: At most one stamp an hour (s).
EVERY = 3600.0
TIMEOUT = 20.0
MAX_TOKEN = 64 * 1024


class TimestampError(ValueError):
    """A timestamp could not be had or kept."""


def settings(config: pathlib.Path) -> dict[str, Any] | None:
    """The authority and its roots, or None (timestamps off)."""
    try:
        found = json.loads((config / CONFIG).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise TimestampError(f"{config / CONFIG} cannot be read: {exc}") from exc
    if (not isinstance(found, dict) or not isinstance(found.get("url"), str)
            or not isinstance(found.get("roots"), list) or not found["roots"]
            or not all(isinstance(r, str) for r in found["roots"])):
        raise TimestampError(f"{config / CONFIG}: needs a url and at least one root")
    return found


def _roots(pems: list[str]) -> list[Any]:
    from cryptography import x509

    roots = []
    for pem in pems:
        try:
            roots.append(x509.load_pem_x509_certificate(pem.encode()))
        except ValueError as exc:
            raise TimestampError(f"a root certificate cannot be read: {exc}") from exc
    return roots


def turn_on(config: pathlib.Path, url: str, roots_pem: str) -> list[str]:
    """Keep *url* and its root certificates (PEM, one or more): timestamps on.
    Roots kept before stay, so earlier tokens still check. Each root's SHA-256
    fingerprint, for the person to compare with the authority's."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    if not url.startswith(("https://", "http://")):
        raise TimestampError("the authority's address must be http(s)")
    try:
        new = x509.load_pem_x509_certificates(roots_pem.encode())
    except ValueError as exc:
        raise TimestampError(f"no root certificate in what was given: {exc}") from exc
    if not new:
        raise TimestampError("no root certificate in what was given")
    from cryptography.hazmat.primitives.serialization import Encoding

    try:
        kept = (settings(config) or {}).get("roots", [])
    except TimestampError:
        kept = []
    pems = list(kept)
    for cert in new:
        pem = cert.public_bytes(Encoding.PEM).decode()
        if pem not in pems:
            pems.append(pem)
    _write(config / CONFIG, json.dumps({"url": url, "roots": pems}, indent=1) + "\n")
    return [cert.fingerprint(hashes.SHA256()).hex(":") for cert in new]


def turn_off(config: pathlib.Path) -> bool:
    try:
        (config / CONFIG).unlink()
        return True
    except FileNotFoundError:
        return False


def _write(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(name, 0o600)
        os.replace(name, path)
    except BaseException:
        pathlib.Path(name).unlink(missing_ok=True)
        raise


def read(directory: pathlib.Path) -> list[Any]:
    """The tokens kept beside the ledger in *directory* (a line that is not
    JSON, as None)."""
    try:
        text = (directory / FILE).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    found: list[Any] = []
    for line in text.splitlines():
        if line.strip():
            try:
                found.append(json.loads(line))
            except ValueError:
                found.append(None)
    return found


def _check_token(response: Any, digest: str, roots: list[Any]) -> int:
    """The authority's time (ms) of a verified token over *digest*."""
    from cryptography import x509
    from rfc3161_client import VerificationError, VerifierBuilder

    imprint = response.tst_info.message_imprint
    if imprint.hash_algorithm != x509.ObjectIdentifier("2.16.840.1.101.3.4.2.1"):
        raise TimestampError("the token is not over a SHA-256 digest")
    problems = []
    for root in roots:
        try:
            VerifierBuilder().add_root_certificate(root).build().verify_message(
                response, digest.encode("ascii"))
            return int(response.tst_info.gen_time.timestamp() * 1000)
        except (VerificationError, ValueError) as exc:
            problems.append(str(exc))
    raise TimestampError(f"the token does not verify: {'; '.join(problems)}")


def stamp(directory: pathlib.Path, config: pathlib.Path, *, force: bool = False,
          now: float | None = None) -> dict[str, Any] | None:
    """Have the ledger's head in *directory* timestamped and keep the token, if
    timestamps are on and it is due: the head changed since the last token, a
    run ended since, and none was had in the last hour (*force*: whenever the
    head changed). The token kept, or None (nothing due)."""
    from rfc3161_client import HashAlgorithm, TimestampRequestBuilder, decode_timestamp_response

    from agentrust_runtime import ledger as runs_ledger

    chosen = settings(config)
    if chosen is None:
        return None
    entries, keys = runs_ledger.read_at(directory)
    if not keys or not entries:
        return None
    verdict = verify_ledger(entries, keys)
    if verdict["classification"] != "verified" or verdict["head"] is None:
        raise TimestampError("the ledger does not verify: it is not timestamped")
    head = verdict["head"]
    tokens = [t for t in read(directory) if isinstance(t, dict)]
    last = tokens[-1] if tokens else None
    if last and last.get("head") == head:
        return None
    if not force:
        since = last["head"]["seq"] if last else -1
        if not any(e.get("event") == "end" for e in entries[since + 1:]):
            return None
        if last and (now or time.time()) * 1000 - last.get("at", 0) < EVERY * 1000:
            return None
    request = (TimestampRequestBuilder().data(head["digest"].encode("ascii"))
               .hash_algorithm(HashAlgorithm.SHA256).nonce(nonce=True)
               .cert_request(cert_request=True).build())
    try:
        answered = httpx.post(chosen["url"], content=request.as_bytes(), timeout=TIMEOUT,
                              headers={"content-type": "application/timestamp-query"})
    except httpx.HTTPError as exc:
        raise TimestampError(f"the authority could not be reached: {exc}") from exc
    if answered.status_code != 200 or len(answered.content) > MAX_TOKEN:
        raise TimestampError(f"the authority answered HTTP {answered.status_code}")
    try:
        response = decode_timestamp_response(answered.content)
    except ValueError as exc:
        raise TimestampError(f"the authority's answer is not a token: {exc}") from exc
    if response.tst_info.nonce != request.nonce:
        raise TimestampError("the authority's token is not for this request")
    at = _check_token(response, head["digest"], _roots(chosen["roots"]))
    kept = {"head": head, "url": chosen["url"], "at": at,
            "token": base64.b64encode(answered.content).decode()}
    with (directory / FILE).open("a", encoding="utf-8") as handle:
        os.chmod(directory / FILE, 0o600)
        handle.write(json.dumps(kept) + "\n")
    return kept


def check(entries: list[Any], tokens: list[Any], pems: list[str] | None) -> list[dict[str, Any]]:
    """Each token held to the ledger: ``verified`` (the authority signed this
    head, at ``time``, and the ledger still holds it), ``rewritten`` (signed,
    but the ledger no longer holds it), ``invalid`` (it does not verify) or
    ``unchecked`` (no roots here to check it with)."""
    from rfc3161_client import decode_timestamp_response

    roots = _roots(pems) if pems else []
    said = []
    for token in tokens:
        head = token.get("head") if isinstance(token, dict) else None
        found: dict[str, Any] = {"head": head, "url": token.get("url") if head else None}
        try:
            if not isinstance(head, dict) or not isinstance(head.get("digest"), str):
                raise TimestampError("not a token as kept")
            if not roots:
                found["state"] = "unchecked"
            else:
                response = decode_timestamp_response(base64.b64decode(token["token"]))
                found["time"] = _check_token(response, head["digest"], roots)
                found["state"] = "verified" if holds_to(entries, head) else "rewritten"
        except (TimestampError, ValueError, KeyError, TypeError) as exc:
            found["state"], found["problem"] = "invalid", str(exc)
        said.append(found)
    return said

