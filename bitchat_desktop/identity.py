"""A throwaway identity. It exists only in memory: never write any of this to disk."""
from __future__ import annotations

import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


class Identity:
    def __init__(self) -> None:
        self.noise_key = X25519PrivateKey.generate()
        self.signing_key = Ed25519PrivateKey.generate()
        self.geo_seed = secrets.token_bytes(32)
        self.nickname = f"anon{secrets.randbelow(9000) + 1000}"
