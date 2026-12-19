import asyncio
import os
import statistics
import time

import httpx
from sqlmodel import Session, delete, select

from db.database import engine
from db.models import Token

BASE_URL = os.getenv("BENCH_URL", "http://127.0.0.1:8000")


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(int(len(sorted_vals) * pct / 100.0), len(sorted_vals) - 1)
    return sorted_vals[idx]


def summarize(name: str, latencies_ms: list[float], elapsed_s: float, ok: int, err: int) -> None:
    s = sorted(latencies_ms)
    rps = (ok + err) / elapsed_s if elapsed_s > 0 else 0.0
    print(f"\n=== {name} ===")
    print(f"Requests: {ok + err} (ok={ok}, err={err}) in {elapsed_s:.2f}s")
    print(f"Throughput: {rps:.1f} req/s")
    print(
        f"Latency (ms): min={s[0]:.1f}  p50={percentile(s, 50):.1f}  "
        f"p95={percentile(s, 95):.1f}  p99={percentile(s, 99):.1f}  "
        f"max={s[-1]:.1f}  avg={statistics.mean(s):.1f}"
    )


async def run_load(
    client: httpx.AsyncClient,
    total: int,
    concurrency: int,
    fn,
) -> tuple[list[float], float, int, int, list]:
    sem = asyncio.Semaphore(concurrency)
    latencies: list[float] = []
    results: list = []
    ok = 0
    err = 0

    async def worker(i: int) -> None:
        nonlocal ok, err
        async with sem:
            t0 = time.perf_counter()
            try:
                res = await fn(client, i)
                dt = (time.perf_counter() - t0) * 1000.0
                latencies.append(dt)
                if res is not None:
                    ok += 1
                    results.append(res)
                else:
                    err += 1
            except Exception:
                latencies.append((time.perf_counter() - t0) * 1000.0)
                err += 1

    start = time.perf_counter()
    await asyncio.gather(*(worker(i) for i in range(total)))
    elapsed = time.perf_counter() - start
    return latencies, elapsed, ok, err, results


async def main() -> None:
    limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
    async with httpx.AsyncClient(base_url=BASE_URL, limits=limits, timeout=15.0) as client:
        # Warmup
        r = await client.get("/healthz")
        assert r.status_code == 204, f"Healthz failed: {r.status_code}"

        # 1. Tokenize (POST /token/vault)
        async def post_token(c: httpx.AsyncClient, i: int):
            resp = await c.post(
                "/token/vault",
                json={"name": f"User {i}", "email": f"user{i}@example.com", "ssn": f"123-45-{i:04d}"},
            )
            return resp.json()["tokenId"] if resp.status_code == 201 else None

        lat, elapsed, ok, err, token_ids = await run_load(client, total=500, concurrency=25, fn=post_token)
        summarize("POST /token/vault (c=25, n=500)", lat, elapsed, ok, err)

        # 2. Detokenize (GET /token/vault/{token_id})
        async def get_token(c: httpx.AsyncClient, i: int):
            tid = token_ids[i % len(token_ids)]
            resp = await c.get(f"/token/vault/{tid}")
            return tid if resp.status_code == 200 else None

        lat, elapsed, ok, err, _ = await run_load(client, total=1000, concurrency=50, fn=get_token)
        summarize("GET /token/vault/{id} (c=50, n=1000)", lat, elapsed, ok, err)

        # 3. Rotate master key + concurrent lazy rewrap on GET
        rot = await client.post("/keys/vault-master-key/rotate")
        assert rot.status_code == 200, rot.text
        new_ver = str(rot.json()["latest_version"])

        lat, elapsed, ok, err, _ = await run_load(client, total=500, concurrency=50, fn=get_token)
        summarize(f"GET during rotation -> v{new_ver} lazy rewrap (c=50, n=500)", lat, elapsed, ok, err)

    # Verify all tokens upgraded and clean up
    with Session(engine) as session:
        rows = session.exec(select(Token).where(Token.token_id.in_(token_ids))).all()
        upgraded = sum(1 for row in rows if row.key_version == new_ver)
        print(f"\nPost-rotation check: {upgraded}/{len(rows)} tokens upgraded to v{new_ver}")
        session.exec(delete(Token).where(Token.token_id.in_(token_ids)))
        session.commit()
        print("Cleanup: deleted benchmark tokens")


if __name__ == "__main__":
    asyncio.run(main())
