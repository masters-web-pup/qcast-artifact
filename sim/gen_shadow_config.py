import argparse
import json
import os
import random

REGIONS = [
    ("NA", 0.40, 28),
    ("EU", 0.35, 32),
    ("AS", 0.18, 36),
    ("OC", 0.07, 40),
]

INTER_RTT = {
    ("NA", "EU"): 85,
    ("EU", "NA"): 85,
    ("NA", "AS"): 155,
    ("AS", "NA"): 155,
    ("NA", "OC"): 170,
    ("OC", "NA"): 170,
    ("EU", "AS"): 150,
    ("AS", "EU"): 150,
    ("EU", "OC"): 180,
    ("OC", "EU"): 180,
    ("AS", "OC"): 110,
    ("OC", "AS"): 110,
}

def write_gml(path, packet_loss=0.0):
    lines = ["graph [", "  directed 0"]
    for i, (_, _, _) in enumerate(REGIONS):
        lines.append("  node [")
        lines.append(f"    id {i}")
        lines.append('    host_bandwidth_down "10 Gbit"')
        lines.append('    host_bandwidth_up "10 Gbit"')
        lines.append("  ]")
    for i, (r1, _, intra1) in enumerate(REGIONS):
        for j, (r2, _, _) in enumerate(REGIONS):
            if j < i:
                continue
            lat_us = int(round((intra1 if i == j else INTER_RTT[(r1, r2)]) * 500))
            lines.append("  edge [")
            lines.append(f"    source {i}")
            lines.append(f"    target {j}")
            lines.append(f'    latency "{lat_us} us"')
            lines.append(f"    packet_loss {packet_loss}")
            lines.append("  ]")
    lines.append("]")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")

def build_topology(n_nodes, dc_frac, seed, homogeneous_d8, home_dc_deg=3, dc_deg=20):
    rng = random.Random(seed)
    n_dc = max(2, int(round(n_nodes * dc_frac)))
    dc_ids = list(range(n_dc))
    home_ids = list(range(n_dc, n_nodes))
    adj = {i: set() for i in range(n_nodes)}

    if homogeneous_d8:
        for u in range(n_nodes):
            cands = [v for v in range(n_nodes) if v != u]
            rng.shuffle(cands)
            for v in cands:
                if len(adj[u]) >= 8:
                    break
                if len(adj[v]) < 8:
                    adj[u].add(v)
                    adj[v].add(u)
        return dc_ids, home_ids, adj

    for u in home_ids:
        picks = rng.sample(dc_ids, min(home_dc_deg, len(dc_ids)))
        for d in picks:
            adj[u].add(d)
            adj[d].add(u)
    for u in home_ids:
        cands = [v for v in home_ids if v != u and v not in adj[u]]
        rng.shuffle(cands)
        for v in cands:
            if len(adj[u]) >= 8:
                break
            if len(adj[v]) < 8:
                adj[u].add(v)
                adj[v].add(u)
    for u in dc_ids:
        cands = [v for v in dc_ids if v != u and v not in adj[u]]
        rng.shuffle(cands)
        for v in cands:
            if len(adj[u]) >= dc_deg:
                break
            if len(adj[v]) < dc_deg:
                adj[u].add(v)
                adj[v].add(u)
    origin_extra = [v for v in range(1, n_nodes) if v not in adj[0]]
    rng.shuffle(origin_extra)
    for v in origin_extra:
        if len(adj[0]) >= max(16, dc_deg):
            break
        adj[0].add(v)
        adj[v].add(0)
    return dc_ids, home_ids, adj

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--nodes", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mode", default="qcast")
    ap.add_argument("--home-down", type=int, default=50)
    ap.add_argument("--home-up", type=int, default=25)
    ap.add_argument("--dc-frac", type=float, default=0.20)
    ap.add_argument("--home-dc-deg", type=int, default=3)
    ap.add_argument("--dc-deg", type=int, default=20)
    ap.add_argument("--packet-loss", type=float, default=0.0)
    ap.add_argument("--proofs", type=int, default=1)
    ap.add_argument("--slots", type=int, default=1)
    ap.add_argument("--byz-frac", type=float, default=0.0)
    ap.add_argument("--sybils", type=int, default=0)
    ap.add_argument("--sybil-prefixes", type=int, default=5)
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--shared-cpu", action="store_true")
    ap.add_argument("--adaptive-fanout", action="store_true")
    ap.add_argument("--have-cancel", action="store_true")
    ap.add_argument("--stop-on-decode", action="store_true")
    ap.add_argument("--homogeneous-d8", action="store_true")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    peers_dir = os.path.join(args.out_dir, "peers")
    metrics_dir = os.path.join(args.out_dir, "metrics")
    os.makedirs(peers_dir, exist_ok=True)
    os.makedirs(metrics_dir, exist_ok=True)

    gml_path = os.path.abspath(os.path.join(args.out_dir, "xatu.gml"))
    write_gml(gml_path, packet_loss=args.packet_loss)

    rng = random.Random(args.seed)
    dc_ids, home_ids, adj = build_topology(
        args.nodes,
        args.dc_frac,
        args.seed,
        args.homogeneous_d8,
        home_dc_deg=args.home_dc_deg,
        dc_deg=args.dc_deg,
    )
    dc_set = set(dc_ids)
    byz_count = int(round((args.nodes - 1) * args.byz_frac))
    byz_set = set(rng.sample(range(1, args.nodes), byz_count)) if byz_count > 0 else set()

    reg_assign = {}
    cdf = []
    acc = 0.0
    for idx, (_, p, _) in enumerate(REGIONS):
        acc += p
        cdf.append((acc, idx))
    for i in range(args.nodes):
        r = rng.random()
        reg_assign[i] = next(idx for c, idx in cdf if r <= c)

    ips = {i: f"11.{(i // 250) + 1}.{(i % 250) + 1}.10" for i in range(args.nodes)}

    for i in range(args.nodes):
        specs = []
        for j in sorted(adj[i]):
            specs.append({
                "id": j,
                "addr": f"{ips[j]}:9000",
                "is_mesh": True,
                "is_dc": j in dc_set,
                "is_staked": True,
            })
        with open(os.path.join(peers_dir, f"node{i}.json"), "w") as f:
            json.dump(specs, f)

    stop_sec = max(24, args.slots * 6 + 16)
    yaml_lines = [
        "general:",
        f"  stop_time: {stop_sec}s",
        f"  seed: {args.seed}",
        "  model_unblocked_syscall_latency: true",
        "network:",
        "  graph:",
        "    type: gml",
        "    file:",
        f"      path: {gml_path}",
        "hosts:",
    ]

    for i in range(args.nodes):
        is_dc = i in dc_set
        bw_down = "1 Gbit" if is_dc else f"{args.home_down} Mbit"
        bw_up = "1 Gbit" if is_dc else f"{args.home_up} Mbit"
        up_mbps = 1000 if is_dc else args.home_up
        flags = [
            f"-id={i}",
            f"-listen={ips[i]}:9000",
            f"-peers={os.path.abspath(os.path.join(peers_dir, f'node{i}.json'))}",
            f"-mode={args.mode}",
            f"-proofs={args.proofs}",
            f"-slots={args.slots}",
            f"-duration={stop_sec - 4}",
            f"-uplink-mbps={up_mbps}",
            f"-gate={'true' if args.gate else 'false'}",
            f"-shared-cpu={'true' if args.shared_cpu else 'false'}",
            f"-adaptive-fanout={'true' if args.adaptive_fanout else 'false'}",
            f"-have-cancel={'true' if args.have_cancel else 'false'}",
            f"-stop-on-decode={'true' if args.stop_on_decode else 'false'}",
            f"-metrics={os.path.abspath(os.path.join(metrics_dir, f'node{i}.csv'))}",
        ]
        if is_dc:
            flags.append("-dc=true")
        if i == 0:
            flags.append("-origin=true")
        if i in byz_set:
            flags.append("-byz=true")
        yaml_lines.extend([
            f"  node{i}:",
            f"    network_node_id: {reg_assign[i]}",
            f'    ip_addr: "{ips[i]}"',
            f'    bandwidth_down: "{bw_down}"',
            f'    bandwidth_up: "{bw_up}"',
            "    processes:",
            f"      - path: {os.path.abspath(args.bin)}",
            f'        args: "{" ".join(flags)}"',
            "        start_time: 1s",
            "        environment:",
            '          GODEBUG: "asyncpreemptoff=1"',
            '          GOMAXPROCS: "1"',
        ])

    victim_targets = f"{ips[0]}:9000,{ips[1]}:9000"
    for s in range(args.sybils):
        pfx = (s % args.sybil_prefixes) + 1
        sip = f"22.10.{pfx}.{s + 10}"
        sflags = [
            f"-id={5000 + s}",
            f"-listen={sip}:9000",
            "-sybil=true",
            f"-sybil-targets={victim_targets}",
            f"-slots={args.slots}",
            f"-duration={stop_sec - 5}",
        ]
        yaml_lines.extend([
            f"  sybil{s}:",
            "    network_node_id: 0",
            f'    ip_addr: "{sip}"',
            '    bandwidth_down: "1 Gbit"',
            '    bandwidth_up: "1 Gbit"',
            "    processes:",
            f"      - path: {os.path.abspath(args.bin)}",
            f'        args: "{" ".join(sflags)}"',
            "        start_time: 2s",
            "        environment:",
            '          GODEBUG: "asyncpreemptoff=1"',
            '          GOMAXPROCS: "1"',
        ])

    with open(os.path.join(args.out_dir, "shadow.yaml"), "w") as f:
        f.write("\n".join(yaml_lines) + "\n")

if __name__ == "__main__":
    main()
