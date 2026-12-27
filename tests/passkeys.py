"""A software passkey (ES256) for tests: it signs a person's answer as a
browser's WebAuthn assertion would (docs/rfcs/signed-answers.md in trace-spec)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any

from agentrust_trace import answers
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Passkey:
    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        numbers = self.key.public_key().public_numbers()
        self.credential = b64(secrets.token_bytes(16))
        self.jwk = {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")),
                    "y": b64(numbers.y.to_bytes(32, "big"))}

    def approver(self) -> dict[str, Any]:
        return {"credential": self.credential, "key": self.jwk, "rp_id": "localhost"}

    def sign(self, kind: str, run_id: str, *, flags: int = 0x05, **members: Any) -> dict[str, str]:
        """The assertion over the statement of an answer of *kind* with *members*
        (approves, index, tool, decision, ...; alternatives, decision, index), as
        a page makes it before the answer's block exists."""
        return self.sign_body(kind, run_id, members, flags=flags)

    def sign_change(self, run_id: str, **members: Any) -> dict[str, str]:
        """The assertion over a change of authority (change, kind, name, nonce)."""
        return self.sign_body("authority", run_id, members)

    def sign_body(self, kind: str, run_id: str, members: dict[str, Any], *,
                  flags: int = 0x05) -> dict[str, str]:
        block = {"run_id": run_id, "kind": kind, "body": members}
        return self.sign_challenge(answers.challenge(answers.statement(block)), flags=flags)

    def sign_challenge(self, challenge: str, *, flags: int = 0x05) -> dict[str, str]:
        """The assertion over *challenge* (base64url), as a browser makes it."""
        client = json.dumps({"type": "webauthn.get", "challenge": challenge,
                             "origin": "http://localhost:8700"}).encode()
        data = hashlib.sha256(b"localhost").digest() + bytes([flags]) + bytes(4)
        signature = self.key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"credential": self.credential, "authenticator_data": b64(data),
                "client_data": b64(client), "signature": b64(signature)}
