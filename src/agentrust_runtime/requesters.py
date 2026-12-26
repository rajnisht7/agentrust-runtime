"""Who may be said to have started a run: the requester keys this user trusts.

A run's contract carries its requester's public key and is signed with it. A
run whose requester key is this machine's own (``requester.pem`` in the config
directory) was started here, by this user; one whose key is in the trusted list
(``trusted-requesters.json``, kept by this user, which a watched agent may not
change) was started by a requester they chose to trust; any other was started by
someone they have not trusted, which a run made up elsewhere would be.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
import time
from typing import Any

from agentrust_trace.sign import _pubkey_from_jwk, jwk_thumbprint, key_to_jwk, load_key

FILE = "trusted-requesters.json"
OWN = "requester.pem"
#: The most requesters the list holds.
MAX = 64


class RequestersError(ValueError):
    """The trusted list, or a change to it, is not usable."""


def load(path: pathlib.Path) -> list[dict[str, Any]]:
    """The trusted requesters: each ``{"key": a public JWK, "name", "added"}``."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise RequestersError(f"{path}: {exc}") from exc
    found = raw.get("requesters") if isinstance(raw, dict) else None
    if not isinstance(found, list):
        raise RequestersError(f"{path}: not a list of trusted requesters")
    return [r for r in found if isinstance(r, dict) and isinstance(r.get("key"), dict)]


def own(config: pathlib.Path) -> dict[str, Any] | None:
    """This machine's requester key, public part only, or None if it has none."""
    try:
        return key_to_jwk(load_key((config / OWN).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def _save(path: pathlib.Path, requesters: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".trusted-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"requesters": requesters}, handle, indent=1)
        os.chmod(name, 0o600)
        os.replace(name, path)
    except BaseException:
        pathlib.Path(name).unlink(missing_ok=True)
        raise


def add(path: pathlib.Path, key: Any, name: Any) -> list[dict[str, Any]]:
    """Trust *key* (an Ed25519 public JWK) as *name*; the list after."""
    try:
        _pubkey_from_jwk(key)  # refuses a private key, or one not Ed25519
    except (ValueError, TypeError) as exc:
        raise RequestersError(f"not a requester's public key: {exc}") from exc
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64:
        raise RequestersError("a trusted requester's name is 1 to 64 characters")
    public = {k: key[k] for k in ("kty", "crv", "x")}
    known = load(path)
    kid = jwk_thumbprint(public)
    known = [r for r in known if jwk_thumbprint(r["key"]) != kid]
    if len(known) >= MAX:
        raise RequestersError(f"at most {MAX} trusted requesters")
    known.append({"key": public, "name": name.strip(), "added": int(time.time() * 1000)})
    _save(path, known)
    return known


def remove(path: pathlib.Path, kid: Any) -> list[dict[str, Any]]:
    """Stop trusting the requester whose key's thumbprint is *kid*; the list after."""
    if not isinstance(kid, str):
        raise RequestersError("say which requester: its key's thumbprint")
    known = [r for r in load(path) if jwk_thumbprint(r["key"]) != kid]
    _save(path, known)
    return known
