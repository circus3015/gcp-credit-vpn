#!/usr/bin/env python3
"""Empirical GCP region latency, jitter & loss prober (Python 3 stdlib only).

Measures direct reachability (bypassing local HTTP(S)_PROXY) toward official
GCP regional endpoints so deployment picks the lowest-latency, lowest-loss,
lowest-jitter primary region for the user's real ISP instead of guessing.
"""
import argparse
import concurrent.futures
import json
import math
import statistics
import sys
import time
import urllib.request

DEFAULT_REGIONS = (
    {
        "region": "asia-east2",
        "label": "Hong Kong",
        "url": "https://asia-east2-5tkroniexa-df.a.run.app/api/ping",
    },
    {
        "region": "asia-northeast1",
        "label": "Tokyo",
        "url": "https://asia-northeast1-5tkroniexa-an.a.run.app/api/ping",
    },
    {
        "region": "asia-east1",
        "label": "Taiwan",
        "url": "https://asia-east1-5tkroniexa-de.a.run.app/api/ping",
    },
    {
        "region": "asia-southeast1",
        "label": "Singapore",
        "url": "https://asia-southeast1-5tkroniexa-as.a.run.app/api/ping",
    },
    {
        "region": "asia-northeast3",
        "label": "Seoul",
        "url": "https://asia-northeast3-5tkroniexa-du.a.run.app/api/ping",
    },
    {
        "region": "us-west1",
        "label": "Oregon (US-West)",
        "url": "https://us-west1-5tkroniexa-uw.a.run.app/api/ping",
    },
)


def compute_region_metrics(rtts_ms: list[float], total_samples: int) -> dict:
    """Compute loss %, median, p95, jitter, and composite quality score (lower is better)."""
    if total_samples <= 0:
        raise ValueError("total_samples must be > 0")
    ok_count = len(rtts_ms)
    loss_pct = round(((total_samples - ok_count) / total_samples) * 100.0, 1)
    if ok_count == 0:
        return {
            "ok": 0,
            "samples": total_samples,
            "loss_pct": 100.0,
            "median_ms": None,
            "p95_ms": None,
            "jitter_ms": None,
            "score": float("inf"),
            "reachable": False,
        }
    ordered = sorted(rtts_ms)
    median_ms = round(statistics.median(ordered), 1)
    p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    p95_ms = round(ordered[p95_idx], 1)
    jitter_ms = round(statistics.pstdev(ordered), 1) if len(ordered) > 1 else 0.0
    # Penalize packet loss heavily (20 ms equivalent per 1% loss) and jitter (0.5x)
    score = round(median_ms + 0.5 * jitter_ms + loss_pct * 20.0, 1)
    return {
        "ok": ok_count,
        "samples": total_samples,
        "loss_pct": loss_pct,
        "median_ms": median_ms,
        "p95_ms": p95_ms,
        "jitter_ms": jitter_ms,
        "score": score,
        "reachable": True,
    }


def _single_http_probe(url: str, timeout: float) -> float | None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method="GET", headers={"Cache-Control": "no-cache"})
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(64)
            if 200 <= resp.status < 500:
                return (time.perf_counter() - t0) * 1000.0
    except Exception:
        return None
    return None


def probe_region(
    entry: dict,
    samples: int = 6,
    timeout: float = 3.0,
    probe_fn=_single_http_probe,
) -> dict:
    # Warm-up probe discarded so TLS session / DNS lookup doesn't skew steady-state RTT
    probe_fn(entry["url"], timeout)
    rtts: list[float] = []
    for _ in range(samples):
        rtt = probe_fn(entry["url"], timeout)
        if rtt is not None:
            rtts.append(rtt)
    metrics = compute_region_metrics(rtts, samples)
    return {
        "region": entry["region"],
        "label": entry["label"],
        **metrics,
    }


def rank_regions(
    regions: tuple[dict, ...] = DEFAULT_REGIONS,
    samples: int = 6,
    timeout: float = 3.0,
    probe_fn=_single_http_probe,
) -> list[dict]:
    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(regions)) as pool:
        futs = [pool.submit(probe_region, r, samples, timeout, probe_fn) for r in regions]
        for fut in futs:
            results.append(fut.result())
    results.sort(key=lambda item: (not item["reachable"], item["score"]))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe GCP regions by direct latency, jitter, and loss")
    parser.add_argument("--samples", type=int, default=6, help="Samples per region after warm-up (default: 6)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Per-probe timeout in seconds (default: 3.0)")
    parser.add_argument("--asia-only", action="store_true", help="Probe Asia regions only")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text table")
    args = parser.parse_args()

    targets = tuple(
        r for r in DEFAULT_REGIONS if (not args.asia_only or r["region"].startswith("asia-"))
    )
    ranked = rank_regions(regions=targets, samples=args.samples, timeout=args.timeout)

    if args.json:
        # Replace inf with null for valid strict JSON
        clean = [
            {**r, "score": None if math.isinf(r["score"]) else r["score"]}
            for r in ranked
        ]
        print(json.dumps(clean, indent=2, ensure_ascii=False))
        return 0

    print(f"{'Region':<18} {'Location':<18} {'Loss':>7} {'Med(ms)':>9} {'P95(ms)':>9} {'Jitter':>8} {'Score':>8}")
    print("-" * 82)
    for r in ranked:
        med = f"{r['median_ms']:.1f}" if r["median_ms"] is not None else "-"
        p95 = f"{r['p95_ms']:.1f}" if r["p95_ms"] is not None else "-"
        jit = f"{r['jitter_ms']:.1f}" if r["jitter_ms"] is not None else "-"
        scr = f"{r['score']:.1f}" if not math.isinf(r["score"]) else "UNREACH"
        print(f"{r['region']:<18} {r['label']:<18} {r['loss_pct']:>6.1f}% {med:>9} {p95:>9} {jit:>8} {scr:>8}")
    if ranked and all(not r["reachable"] for r in ranked):
        print(
            "\nNote: all *.a.run.app probes failed. This may mean your ISP filters Cloud Run hostnames "
            "rather than Compute Engine VMs; test ephemeral VM IPs on TCP 443 directly before deciding.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
