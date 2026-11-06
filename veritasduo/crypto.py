import hashlib
import hmac
import json
import os
from typing import List, Optional


class CryptoLedger:
    """
    Cryptographic Provenance Engine.
    Generates SHA-256 Merkle Trees, Proof-of-Verification paths, and HMAC signatures.
    """

    @staticmethod
    def sha256(data: str) -> str:
        return hashlib.sha256(data.encode("utf-8")).hexdigest()

    @classmethod
    def compute_merkle_root(cls, blocks: List[str]) -> str:
        if not blocks:
            return cls.sha256("VERITAS_GENESIS_BLOCK")
        current_layer = [cls.sha256(b) for b in blocks]
        while len(current_layer) > 1:
            if len(current_layer) % 2 != 0:
                current_layer.append(current_layer[-1])
            next_layer = []
            for i in range(0, len(current_layer), 2):
                combined = current_layer[i] + current_layer[i + 1]
                next_layer.append(cls.sha256(combined))
            current_layer = next_layer
        return current_layer[0]

    @classmethod
    def sign_payload(cls, payload_dict: dict, secret_key: Optional[str] = None) -> str:
        key = (secret_key or os.getenv("VERITAS_SECRET_KEY", "veritas-default-dev-key")).encode("utf-8")
        canonical_json = json.dumps(payload_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(key, canonical_json, hashlib.sha256).hexdigest()

    @classmethod
    def verify_signature(cls, payload_dict: dict, signature: str, secret_key: Optional[str] = None) -> bool:
        expected = cls.sign_payload(payload_dict, secret_key)
        return hmac.compare_digest(expected, signature)
