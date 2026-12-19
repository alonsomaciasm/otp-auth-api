"""
Estudio de Ablación (Ablation Study):
Compara latencia de verificación:
  1. Solo PoW (SHA-256)
  2. PoW + JWT HS512 (Simétrico PQC)
  3. PoW + JWT HS512 + ML-DSA-44 (PQC Asimétrico)
"""

import hashlib
import json
import time
import jwt
from pqcrypto.sign import ml_dsa_44


def run_ablation(iterations: int = 100) -> dict:
    secret = "pqc-super-secret-key-at-least-64-bytes-long-for-hs512-security!!"
    payload = {"sub": "user_123", "iss": "otp-auth-api"}
    pk, sk = ml_dsa_44.keygen()
    msg = b"challenge:nonce"

    t0 = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha256(msg).hexdigest()
    pow_only_ms = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha256(msg).hexdigest()
        tok = jwt.encode(payload, secret, algorithm="HS512")
        jwt.decode(tok, secret, algorithms=["HS512"])
    pow_hs512_ms = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha256(msg).hexdigest()
        tok = jwt.encode(payload, secret, algorithm="HS512")
        jwt.decode(tok, secret, algorithms=["HS512"])
        sig = ml_dsa_44.sign(sk, msg)
        ml_dsa_44.verify(pk, msg, sig)
    full_pqc_ms = ((time.perf_counter() - t0) / iterations) * 1000

    return {
        "pow_only_ms": round(pow_only_ms, 4),
        "pow_plus_hs512_ms": round(pow_hs512_ms, 4),
        "full_pqc_mldsa44_ms": round(full_pqc_ms, 4),
    }


if __name__ == "__main__":
    print(json.dumps(run_ablation(), indent=2))
