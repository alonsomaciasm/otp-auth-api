"""
Prueba End-to-End del flujo completo de autenticación Zero-Trust:
GET /api/v1/auth/pow-challenge -> resolver nonce -> medir latencia total.
Uso:
  TARGET_URL=https://otp-test.it2id.cc .venv/bin/python research/experiments/phase5_validation/e2e_auth_flow.py
"""

import hashlib
import json
import os
import time
import httpx

TARGET_URL = os.getenv("TARGET_URL", "https://otp-test.it2id.cc")


def solve_pow(challenge_id: str, difficulty_bits: int) -> tuple[int, float]:
    prefix = "0" * (difficulty_bits // 4)
    t0 = time.perf_counter()
    n = 0
    while True:
        h = hashlib.sha256(f"{challenge_id}:{n}".encode()).hexdigest()
        if h.startswith(prefix):
            return n, (time.perf_counter() - t0) * 1000
        n += 1


def main():
    t_total = time.perf_counter()
    with httpx.Client(timeout=15.0) as client:
        r1 = client.get(f"{TARGET_URL}/api/v1/auth/pow-challenge")
        r1.raise_for_status()
        data = r1.json()
        nonce, pow_ms = solve_pow(data["challenge_id"], data["difficulty_bits"])

    total_ms = (time.perf_counter() - t_total) * 1000
    print(json.dumps({
        "target": TARGET_URL,
        "difficulty_bits": data["difficulty_bits"],
        "nonce_found": nonce,
        "client_pow_ms": round(pow_ms, 2),
        "total_e2e_ms": round(total_ms, 2),
    }, indent=2))


if __name__ == "__main__":
    main()
