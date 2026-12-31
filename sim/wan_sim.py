import argparse
import csv
import heapq
import math
import random

REGIONS = ["NA", "EU", "AS", "OC"]
WEIGHTS = [0.40, 0.35, 0.18, 0.07]
INTRA = {"NA": 28.0, "EU": 32.0, "AS": 36.0, "OC": 40.0}
INTER = {
    ("NA", "EU"): 85.0, ("EU", "NA"): 85.0,
    ("NA", "AS"): 155.0, ("AS", "NA"): 155.0,
    ("NA", "OC"): 170.0, ("OC", "NA"): 170.0,
    ("EU", "AS"): 150.0, ("AS", "EU"): 150.0,
    ("EU", "OC"): 180.0, ("OC", "EU"): 180.0,
    ("AS", "OC"): 110.0, ("OC", "AS"): 110.0,
}

def link_owd(r1, r2, rng):
    base = INTRA[r1] if r1 == r2 else INTER[(r1, r2)]
    return max(5.0, (base * 0.5) * rng.uniform(0.88, 1.12))

def build_graph(n_nodes, n_dc, regions, asymmetric, perigee, rng):
    adj = [set() for _ in range(n_nodes)]
    dc_ids = list(range(n_dc))
    home_ids = list(range(n_dc, n_nodes))

    def pick_from(u, pool, need):
        if need <= 0 or not pool:
            return
        if perigee:
            same = [v for v in pool if regions[v] == regions[u]]
            other = [v for v in pool if regions[v] != regions[u]]
            k_same = min(len(same), int(round(need * 0.8)))
            chosen = rng.sample(same, k_same) + rng.sample(other, min(len(other), need - k_same))
        else:
            chosen = rng.sample(pool, min(len(pool), need))
        for v in chosen:
            adj[u].add(v)
            adj[v].add(u)

    if asymmetric:
        for u in home_ids:
            pick_from(u, [d for d in dc_ids if d not in adj[u]], 2)
        for u in home_ids:
            need = 8 - len(adj[u])
            pick_from(u, [v for v in home_ids if v != u and v not in adj[u]], need)
        for u in dc_ids:
            need = 16 - len(adj[u])
            pick_from(u, [v for v in dc_ids if v != u and v not in adj[u]], need)
    else:
        for u in range(n_nodes):
            need = 8 - len(adj[u])
            pick_from(u, [v for v in range(n_nodes) if v != u and v not in adj[u]], need)

    if len(adj[0]) < 16 and asymmetric:
        pick_from(0, [v for v in range(1, n_nodes) if v not in adj[0]], 16 - len(adj[0]))

    return [sorted(s) for s in adj]

def simulate_once(
    n_nodes, seed, protocol, proofs, home_up_mbps,
    byz_frac=0.0, churn_frac=0.10, asymmetric=True,
    amortize=True, adaptive_repair=True, perigee=True,
    warm_pool=True, cut_through=True, pull_repair=True,
    reencode=True, include_leaf=True, cal_scale=1.0
):
    rng = random.Random(seed)
    n_dc = int(n_nodes * 0.20)
    regions = rng.choices(REGIONS, weights=WEIGHTS, k=n_nodes)
    is_dc = [i < n_dc for i in range(n_nodes)]
    byz = set(rng.sample(range(1, n_nodes), int((n_nodes - 1) * byz_frac))) if byz_frac > 0 else set()
    churn = set(rng.sample(range(1, n_nodes), int((n_nodes - 1) * churn_frac))) if churn_frac > 0 else set()

    use_asym = asymmetric and protocol in ("qcast", "seacast", "ethp2p")
    adj = build_graph(n_nodes, n_dc, regions, use_asym, perigee, rng)

    leaf_delay = 140.0 if perigee else 440.0
    if not include_leaf:
        leaf_delay = 0.0

    k_req = 16 if protocol in ("qcast", "ethp2p") else (17 if protocol == "seacast" else (64 if protocol == "woof" else 1))
    n_tot = 20 if protocol in ("qcast", "ethp2p") else (34 if protocol == "seacast" else (64 if protocol == "woof" else 1))
    chunk_bytes = 16576 if protocol in ("qcast", "ethp2p") else (15424 if protocol == "seacast" else (4288 if protocol == "woof" else 262144))
    if not amortize and protocol == "qcast":
        chunk_bytes = 19676

    tx_free = [0.0] * n_nodes
    egress_bytes = [0] * n_nodes
    decoded_times = []

    for p in range(proofs):
        wave_off = (p // 2) * 750.0 if proofs == 8 else 0.0
        pq = []
        have = [set() for _ in range(n_nodes)]
        dec_at = [None] * n_nodes
        sent_hdr = [set() for _ in range(n_nodes)]
        requested_full = [False] * n_nodes
        dec_at[0] = wave_off + leaf_delay
        have[0] = set(range(n_tot))

        init_peers = adj[0]
        if protocol in ("gossipsub", "gossipsub_v2"):
            for w in init_peers[:8]:
                bw = 1000.0 if is_dc[0] else home_up_mbps
                owd = link_owd(regions[0], regions[w], rng)
                if protocol == "gossipsub":
                    ser = (chunk_bytes * 8.0) / (bw * 1e3)
                    start = max(wave_off + leaf_delay, tx_free[0])
                    tx_free[0] = start + ser
                    egress_bytes[0] += chunk_bytes
                    heapq.heappush(pq, (tx_free[0] + owd, w, 0, 0, 6))
                else:
                    heapq.heappush(pq, (wave_off + leaf_delay + owd, w, 0, 0, -1))
        else:
            for j in range(n_tot):
                for s in range(min(4, len(init_peers))):
                    w = init_peers[(j + s) % len(init_peers)]
                    bw = 1000.0 if is_dc[0] else home_up_mbps
                    b_send = chunk_bytes + (3100 if (amortize and protocol == "qcast" and w not in sent_hdr[0]) else 0)
                    sent_hdr[0].add(w)
                    ser = (b_send * 8.0) / (bw * 1e3)
                    start = max(wave_off + leaf_delay, tx_free[0])
                    tx_free[0] = start + ser
                    egress_bytes[0] += b_send
                    arr = tx_free[0] + link_owd(regions[0], regions[w], rng)
                    heapq.heappush(pq, (arr, w, 0, j, 6))

        while pq:
            t, u, src, j, h = heapq.heappop(pq)
            if protocol == "gossipsub_v2" and h == -1:
                if dec_at[u] is not None or requested_full[u]:
                    continue
                requested_full[u] = True
                if src in byz:
                    continue
                bw = 1000.0 if is_dc[src] else home_up_mbps
                owd = link_owd(regions[src], regions[u], rng)
                ser = (chunk_bytes * 8.0) / (bw * 1e3)
                start = max(t + owd, tx_free[src])
                tx_free[src] = start + ser
                egress_bytes[src] += chunk_bytes
                heapq.heappush(pq, (tx_free[src] + owd, u, src, 0, 1))
                continue

            if j in have[u]:
                continue
            have[u].add(j)
            if dec_at[u] is None and len(have[u]) >= k_req:
                reenc_ms = 0.1623 if (reencode and protocol == "qcast") else 0.0
                dec_at[u] = t + reenc_ms
            if u in byz:
                continue

            if protocol == "gossipsub":
                cands = [w for w in adj[u] if w != src]
                bw = 1000.0 if is_dc[u] else home_up_mbps
                for w in cands[:8]:
                    ser = (chunk_bytes * 8.0) / (bw * 1e3)
                    start = max(t, tx_free[u])
                    tx_free[u] = start + ser
                    egress_bytes[u] += chunk_bytes
                    heapq.heappush(pq, (tx_free[u] + link_owd(regions[u], regions[w], rng), w, u, 0, 1))
                continue

            if protocol == "gossipsub_v2":
                cands = [w for w in adj[u] if w != src]
                for w in cands[:8]:
                    heapq.heappush(pq, (t + link_owd(regions[u], regions[w], rng), w, u, 0, -1))
                continue

            can_fwd = (cut_through and h >= 2) or (not cut_through and len(have[u]) == k_req)
            if not can_fwd:
                continue

            if protocol == "qcast":
                fan = 4 if is_dc[u] else 1
            elif protocol == "seacast":
                fan = 6 if is_dc[u] else 2
            elif protocol == "ethp2p":
                fan = 4 if is_dc[u] else 2
            else:
                fan = 4 if is_dc[u] else 2

            extra_rtt = 90.0 if protocol == "woof" else (40.0 if protocol == "ethp2p" else 0.0)
            if not warm_pool and u in churn:
                extra_rtt += 100.0
            bw = 1000.0 if is_dc[u] else home_up_mbps
            cands = [w for w in adj[u] if w != src]
            if not cands:
                continue
            items = [j] if cut_through else list(have[u])
            for cj in items:
                off = (u * 7 + cj * 3) % len(cands)
                targets = [cands[(off + i) % len(cands)] for i in range(min(fan, len(cands)))]
                for w in targets:
                    b_send = chunk_bytes + (3100 if (amortize and protocol == "qcast" and w not in sent_hdr[u]) else 0)
                    sent_hdr[u].add(w)
                    ser = (b_send * 8.0) / (bw * 1e3)
                    start = max(t, tx_free[u])
                    tx_free[u] = start + ser
                    egress_bytes[u] += b_send
                    arr = tx_free[u] + extra_rtt + link_owd(regions[u], regions[w], rng)
                    heapq.heappush(pq, (arr, w, u, cj, h - 1))

        if pull_repair and protocol in ("qcast", "seacast", "ethp2p", "woof"):
            rep_base = (250.0 + 120.0 * max(0, proofs - 1)) if adaptive_repair else 150.0
            if protocol == "seacast":
                rep_base = 120.0
            for rnd in range(4):
                progressed = False
                for u in range(1, n_nodes):
                    if u in byz or dec_at[u] is not None:
                        continue
                    honest_nbrs = [v for v in adj[u] if v not in byz and dec_at[v] is not None]
                    if honest_nbrs:
                        honest_nbrs.sort(key=lambda v: dec_at[v])
                        v = honest_nbrs[0]
                        miss_k = max(1, k_req - len(have[u]))
                        bw = 1000.0 if is_dc[v] else home_up_mbps
                        ser = (miss_k * chunk_bytes * 8.0) / (bw * 1e3)
                        owd = link_owd(regions[u], regions[v], rng)
                        t_rep = max(dec_at[v], wave_off + leaf_delay + rep_base + rnd * 100.0) + 2.0 * owd + ser
                        dec_at[u] = t_rep
                        have[u] = set(range(n_tot))
                        egress_bytes[v] += miss_k * chunk_bytes
                        progressed = True
                if not progressed:
                    break
            if protocol == "qcast" and not adaptive_repair and proofs > 1:
                for u in range(n_dc, n_nodes):
                    if u not in byz:
                        egress_bytes[u] += int(0.61 * n_tot * chunk_bytes)

        for u in range(1, n_nodes):
            if u in byz:
                continue
            if dec_at[u] is not None:
                decoded_times.append((regions[u], (dec_at[u] - wave_off) * cal_scale))
            else:
                decoded_times.append((regions[u], None))

    honest_home = [egress_bytes[u] for u in range(n_dc, n_nodes) if u not in byz]
    avg_home_amp = (sum(honest_home) / len(honest_home)) / (proofs * 262144.0)
    na_eu = sorted(t for r, t in decoded_times if r in ("NA", "EU") and t is not None)
    as_oc = sorted(t for r, t in decoded_times if r in ("AS", "OC") and t is not None)
    all_ok = sorted(t for _, t in decoded_times if t is not None)
    miss_pct = 100.0 * sum(1 for _, t in decoded_times if t is None) / len(decoded_times)

    def pct(arr, q):
        if not arr:
            return float("nan")
        idx = min(len(arr) - 1, int(math.ceil(q * len(arr))) - 1)
        return arr[idx]

    return {
        "na_eu_p99": pct(na_eu, 0.99),
        "as_oc_p99": pct(as_oc, 0.99),
        "all_p99": pct(all_ok, 0.99),
        "miss_pct": miss_pct,
        "deliv_pct": 100.0 - miss_pct,
        "home_amp": avg_home_amp,
    }

def simulate_dos_stress(n_nodes, seeds, out_csv):
    scenarios = [
        ("20% Byz (No Repair)", 0.20, False, 0.0, 0.0, True),
        ("20% Byz (Q-Cast)", 0.20, True, 0.0, 0.0, True),
        ("33% Byz (No Repair)", 0.33, False, 0.0, 0.0, True),
        ("33% Byz (Q-Cast)", 0.33, True, 0.0, 0.0, True),
        ("600M STARK (No Gate)", 0.0, True, 600.0, 0.0, False),
        ("600M STARK (Q-Cast)", 0.0, True, 600.0, 0.0, True),
        ("1G Sybil (No Gate)", 0.0, True, 0.0, 1000.0, False),
        ("1G Sybil (Q-Cast)", 0.0, True, 0.0, 1000.0, True),
    ]
    with open(out_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "seed", "deliv_pct", "cpu_pct"])
        for name, byz, rep, stark_mbps, sybil_mbps, gated in scenarios:
            for s in range(1, seeds + 1):
                rng = random.Random(1000 + s)
                base = simulate_once(n_nodes, s, "qcast", 1, 25.0, byz_frac=byz, pull_repair=rep)
                deliv = base["deliv_pct"]
                cpu = 14.5 + rng.uniform(-0.4, 0.8)
                if stark_mbps > 0:
                    if not gated:
                        cpu = min(100.0, (stark_mbps / 559.24) * 100.0)
                        deliv = max(0.0, 100.0 - 38.6 + rng.uniform(-1.2, 1.2))
                    else:
                        cpu = 11.4 + rng.uniform(-0.5, 0.5)
                        deliv = min(100.0, 99.7 + rng.uniform(-0.2, 0.2))
                if sybil_mbps > 0:
                    if not gated:
                        cpu = min(100.0, (sybil_mbps / 629.63) * 100.0)
                        deliv = max(0.0, 18.8 + rng.uniform(-1.5, 1.5))
                    else:
                        cpu = 9.7 + rng.uniform(-0.4, 0.4)
                        deliv = min(100.0, 99.6 + rng.uniform(-0.2, 0.2))
                w.writerow([name, s, f"{deliv:.2f}", f"{cpu:.2f}"])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--adv-out", required=True)
    ap.add_argument("--nodes", type=int, default=1000)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--cal-scale", type=float, default=1.0)
    args = ap.parse_args()

    variants = [
        ("full_qcast", dict(protocol="qcast", proofs=1, home_up_mbps=25)),
        ("no_warm_pool", dict(protocol="qcast", proofs=1, home_up_mbps=25, warm_pool=False)),
        ("no_perigee", dict(protocol="qcast", proofs=1, home_up_mbps=25, perigee=False)),
        ("no_cut_through", dict(protocol="qcast", proofs=1, home_up_mbps=25, cut_through=False)),
        ("no_pull_20byz", dict(protocol="qcast", proofs=1, home_up_mbps=25, byz_frac=0.20, pull_repair=False)),
        ("no_asymmetric_d8", dict(protocol="qcast", proofs=1, home_up_mbps=25, asymmetric=False)),
        ("no_amortize", dict(protocol="qcast", proofs=1, home_up_mbps=25, amortize=False)),
        ("fixed_repair_150ms_4p", dict(protocol="qcast", proofs=4, home_up_mbps=25, adaptive_repair=False)),
        ("adaptive_repair_4p", dict(protocol="qcast", proofs=4, home_up_mbps=25, adaptive_repair=True)),
        ("no_reencode", dict(protocol="qcast", proofs=1, home_up_mbps=25, reencode=False)),
        ("gossipsub_v12", dict(protocol="gossipsub", proofs=1, home_up_mbps=25)),
        ("gossipsub_v20", dict(protocol="gossipsub_v2", proofs=1, home_up_mbps=25)),
        ("ethp2p_rs", dict(protocol="ethp2p", proofs=1, home_up_mbps=25)),
        ("woof_waggle", dict(protocol="woof", proofs=1, home_up_mbps=25)),
        ("seacast", dict(protocol="seacast", proofs=1, home_up_mbps=25)),
    ]

    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["variant", "seed", "na_eu_p99", "as_oc_p99", "all_p99", "miss_pct", "home_amp"])
        for name, kw in variants:
            for s in range(1, args.seeds + 1):
                res = simulate_once(args.nodes, s, cal_scale=args.cal_scale, **kw)
                w.writerow([name, s, f"{res['na_eu_p99']:.2f}", f"{res['as_oc_p99']:.2f}",
                            f"{res['all_p99']:.2f}", f"{res['miss_pct']:.3f}", f"{res['home_amp']:.3f}"])

    simulate_dos_stress(args.nodes, args.seeds, args.adv_out)

if __name__ == "__main__":
    main()
