"""
Simulación de ataque OTP Flooding sin PoW válido contra el VPS.
Mide tasa de bloqueo y latencia de rechazo perimetral.
Uso:
  TARGET_URL=https://otp-test.it2id.cc .venv/bin/python tests/08_attack_simulation.py
"""

import asyncio
import json
import os
import statistics
import time
import httpx

TARGET_URL = os.getenv("TARGET_URL", "https://otp-test.it2id.cc")
ATTACK_REQUESTS = int(os.getenv("ATTACK_REQUESTS", "100"))
CONCURRENCY = int(os.getenv("CONCURRENCY", "20"))


async def attack_worker(client: httpx.AsyncClient, queue: asyncio.Queue, blocked: list, bypassed: list, latencies: list):
    while not queue.empty():
        _ = await queue.get()
        t0 = time.perf_counter()
        try:
            resp = await client.post(
                f"{TARGET_URL}/api/v1/auth/request-otp",
                json={"email": "victim@it2id.cc", "pow_nonce": "0", "pow_challenge_token": "invalid.token.sig"},
            )
            latencies.append((time.perf_counter() - t0) * 1000)
            if resp.status_code in (400, 401, 403, 422, 429):
                blocked.append(resp.status_code)
            else:
                bypassed.append(resp.status_code)
        except Exception:
            blocked.append("conn_err")
        finally:
            queue.task_done()


async def main():
    queue: asyncio.Queue = asyncio.Queue()
    for i in range(ATTACK_REQUESTS):
        queue.put_nowait(i)

    blocked, bypassed, latencies = [], [], []
    async with httpx.AsyncClient(timeout=10.0) as client:
        tasks = [asyncio.create_task(attack_worker(client, queue, blocked, bypassed, latencies)) for _ in range(CONCURRENCY)]
        await asyncio.gather(*tasks)

    print(json.dumps({
        "target": TARGET_URL,
        "attack_requests": ATTACK_REQUESTS,
        "blocked_count": len(blocked),
        "bypassed_count": len(bypassed),
        "block_rate_pct": round((len(blocked) / ATTACK_REQUESTS) * 100, 2),
        "avg_reject_ms": round(statistics.mean(latencies), 2) if latencies else None,
    }, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
