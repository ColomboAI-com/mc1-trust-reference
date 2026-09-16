import base64
import json
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

from verify_registry import VerificationError, canonical_claim, passport, verify_record


def enc(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


class RegistryVerifierTests(unittest.TestCase):
    def record(self):
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": enc(numbers.x.to_bytes(32, "big")), "y": enc(numbers.y.to_bytes(32, "big"))}
        claim = {"agent_name": "Example agent", "agent_id": "tagn_example", "aats_version": "0.9", "certificate_class": "AATS-Agent"}
        der = key.sign(canonical_claim(claim), ec.ECDSA(SHA256()))
        r, s = decode_dss_signature(der)
        record = {"status": "ACTIVE", "signature_alg": "ES256", "key_id": "issuer-1", "public_jwk": jwk, "claim": claim, "signature": enc(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}
        return record, jwk

    def test_verifies_pinned_active_record_and_renders_passport(self):
        record, jwk = self.record()
        claim = verify_record(record, jwk, "issuer-1")
        self.assertIn("Example agent", passport(claim))

    def test_rejects_changed_claim_status_and_key(self):
        record, jwk = self.record()
        for mutation in ("claim", "status", "key"):
            candidate = json.loads(json.dumps(record))
            expected = jwk
            if mutation == "claim": candidate["claim"]["agent_name"] = "Forged"
            if mutation == "status": candidate["status"] = "SUSPENDED"
            if mutation == "key": expected = {**jwk, "x": enc(b"\x01" * 32)}
            with self.subTest(mutation=mutation), self.assertRaises(VerificationError):
                verify_record(candidate, expected, "issuer-1")


if __name__ == "__main__":
    unittest.main()
