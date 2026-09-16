"""Fail-closed MC-1 Trust registry verifier and minimal Trust Passport renderer."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256


class VerificationError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def canonical_claim(claim: dict) -> bytes:
    return json.dumps(claim, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def verify_record(record: dict, pinned_jwk: dict, expected_key_id: str) -> dict:
    if record.get("status") != "ACTIVE" or record.get("signature_alg") != "ES256":
        raise VerificationError("Registry record is not ACTIVE with ES256")
    if record.get("key_id") != expected_key_id or record.get("public_jwk") != pinned_jwk:
        raise VerificationError("Registry issuer key does not match the pinned trust anchor")
    if pinned_jwk.get("kty") != "EC" or pinned_jwk.get("crv") != "P-256":
        raise VerificationError("Pinned key must be an EC P-256 JWK")
    claim = record.get("claim")
    if not isinstance(claim, dict):
        raise VerificationError("Registry claim is missing")
    raw = b64url(str(record.get("signature", "")))
    if len(raw) != 64:
        raise VerificationError("Invalid ES256 signature length")
    public_key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64url(pinned_jwk["x"]), "big"),
        int.from_bytes(b64url(pinned_jwk["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        public_key.verify(der, canonical_claim(claim), ec.ECDSA(SHA256()))
    except (InvalidSignature, ValueError, KeyError) as exc:
        raise VerificationError("Registry signature is invalid") from exc
    return claim


def fetch_record(base_url: str, certificate_id: str) -> dict:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise VerificationError("Registry base URL must be HTTPS without credentials or query")
    request = Request(base_url.rstrip("/") + "/v1/trust/registry/" + quote(certificate_id, safe=""), headers={"Accept": "application/json"})
    try:
        with build_opener(NoRedirect).open(request, timeout=10) as response:
            record = json.load(response)
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise VerificationError("Registry lookup failed") from exc
    if not isinstance(record, dict):
        raise VerificationError("Registry response must be an object")
    return record


def passport(claim: dict) -> str:
    fields = (("System", "agent_name"), ("Agent ID", "agent_id"), ("Organization", "organization_id"), ("Class", "certificate_class"), ("AATS version", "aats_version"), ("Capability gate", "capability_gate"), ("Valid until", "valid_until"))
    return "\n".join(["MC-1 TRUST PASSPORT", "Status: ACTIVE", *[f"{label}: {claim.get(key, 'not stated')}" for label, key in fields]])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("certificate_id")
    parser.add_argument("--registry", default="https://api.colomboai.com")
    parser.add_argument("--issuer-jwk", type=Path, required=True)
    parser.add_argument("--key-id", required=True)
    args = parser.parse_args()
    pinned = json.loads(args.issuer_jwk.read_text(encoding="utf-8"))
    print(passport(verify_record(fetch_record(args.registry, args.certificate_id), pinned, args.key_id)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
