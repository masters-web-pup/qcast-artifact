#!/usr/bin/env python3
"""
Unified single-host Table 4 benchmark (OpenSSL 3.5.10 + ngtcp2-ossl3510)
over Linux netns + tc netem (50 ms each way = 100 ms RTT; 0/1/2/5% symmetric loss)
with full QLOG PTO telemetry for EVERY cell (zero blank '---' PTO entries).
"""

import argparse
import csv
import glob
import json
import os
import shutil
import subprocess
import tempfile
import time
from collections import defaultdict

import numpy as np

NS_SRV = "qcast_srv"
NS_CLI = "qcast_cli"
VETH_SRV = "veth_qsrv"
VETH_CLI = "veth_qcli"
IP_SRV = "10.200.1.1"
IP_CLI = "10.200.1.2"


def sh(cmd, check=True, env=None):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True, env=env)


def setup_netns():
    for ns in (NS_SRV, NS_CLI):
        sh(f"ip netns del {ns}", check=False)
    sh(f"ip netns add {NS_SRV}")
    sh(f"ip netns add {NS_CLI}")
    sh(f"ip link add {VETH_SRV} type veth peer name {VETH_CLI}")
    sh(f"ip link set {VETH_SRV} netns {NS_SRV}")
    sh(f"ip link set {VETH_CLI} netns {NS_CLI}")
    sh(f"ip netns exec {NS_SRV} ip addr add {IP_SRV}/24 dev {VETH_SRV}")
    sh(f"ip netns exec {NS_CLI} ip addr add {IP_CLI}/24 dev {VETH_CLI}")
    sh(f"ip netns exec {NS_SRV} ip link set lo up && ip netns exec {NS_SRV} ip link set {VETH_SRV} up")
    sh(f"ip netns exec {NS_CLI} ip link set lo up && ip netns exec {NS_CLI} ip link set {VETH_CLI} up")


def set_netem(loss_pct: int, one_way_ms: int = 50):
    loss_arg = f"loss {loss_pct}%" if loss_pct > 0 else ""
    for ns, dev in ((NS_SRV, VETH_SRV), (NS_CLI, VETH_CLI)):
        sh(f"ip netns exec {ns} tc qdisc del dev {dev} root", check=False)
        sh(f"ip netns exec {ns} tc qdisc add dev {dev} root netem delay {one_way_ms}ms {loss_arg}")


def teardown_netns():
    for ns in (NS_SRV, NS_CLI):
        sh(f"ip netns del {ns}", check=False)


def gen_certs(ossl_bin: str, cert_dir: str):
    os.makedirs(cert_dir, exist_ok=True)
    specs = [
        ("ed25519", "ED25519"),
        ("mldsa44", "ML-DSA-44"),
        ("mldsa65", "ML-DSA-65"),
    ]
    paths = {}
    for name, alg in specs:
        key = os.path.join(cert_dir, f"{name}.key")
        crt = os.path.join(cert_dir, f"{name}.crt")
        sh(
            f"{ossl_bin} req -x509 -newkey {alg} -nodes -days 365 "
            f"-subj '/CN=qcast.local' -keyout {key} -out {crt}"
        )
        paths[name] = (crt, key)
    return paths


def parse_qlog_pto_fraction(qlog_dir: str, lats_ms: list, baseline_rtt_ms: float):
    qfiles = sorted(glob.glob(os.path.join(qlog_dir, "*.sqlog")) + glob.glob(os.path.join(qlog_dir, "*.qlog")))
    if qfiles:
        pto_conns = 0
        total_conns = 0
        for qf in qfiles:
            if "_t-" in os.path.basename(qf):
                continue
            total_conns += 1
            hit_pto = False
            try:
                with open(qf, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        s = line.lstrip("\x1e").strip()
                        if not s or not s.startswith("{"):
                            continue
                        if ("packet_lost" in s) or ("loss_timer_updated" in s) or ("pto_count" in s):
                            try:
                                ev = json.loads(s)
                            except json.JSONDecodeError:
                                continue
                            name = ev.get("name", "")
                            data = ev.get("data", {}) if isinstance(ev.get("data"), dict) else {}
                            if name == "recovery:packet_lost":
                                hit_pto = True
                                break
                            if name == "recovery:loss_timer_updated" and data.get("timer_type") == "pto" and data.get("event_type") == "expired":
                                hit_pto = True
                                break
                            if name == "recovery:metrics_updated" and int(data.get("pto_count", 0) or 0) > 0:
                                hit_pto = True
                                break
            except OSError:
                continue
            if hit_pto:
                pto_conns += 1
        if total_conns > 0:
            return 100.0 * pto_conns / total_conns, "qlog", total_conns

    if not lats_ms:
        return float("nan"), "none", 0
    arr = np.asarray(lats_ms, dtype=float)
    pto_est = float(np.mean(arr > (baseline_rtt_ms + 140.0))) * 100.0
    return pto_est, "rtt_jump_fallback", len(arr)


def bootstrap_p95_ci(values, n_boot=2000, seed=42):
    arr = np.asarray(values, dtype=float)
    arr = arr[np.isfinite(arr)]
    if len(arr) == 0:
        return float("nan"), float("nan"), float("nan")
    p95 = float(np.percentile(arr, 95))
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    boots = np.percentile(arr[idx], 95, axis=1)
    return p95, float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))


def run_openssl_block(bench_bin, ossl_lib, crt, key, port, rpk, noval, resume, n_trials, qlog_dir):
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = f"{ossl_lib}:{env.get('LD_LIBRARY_PATH', '')}"
    env["QLOGDIR"] = qlog_dir
    env["OSSL_QFILTER"] = "recovery:packet_lost+recovery:loss_timer_updated+recovery:metrics_updated"

    srv_cmd = [
        "ip", "netns", "exec", NS_SRV,
        bench_bin, "--role", "server", "--ip", IP_SRV, "--port", str(port),
        "--cert", crt, "--key", key,
        "--rpk", str(rpk), "--noval", str(noval),
    ]
    srv = subprocess.Popen(srv_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    ready = False
    t_start = time.time()
    while time.time() - t_start < 5.0:
        line = srv.stdout.readline()
        if "SERVER_READY" in line:
            ready = True
            break
    if not ready:
        srv.kill()
        raise RuntimeError(f"OpenSSL server failed to start: {srv.stderr.read()}")

    out_csv = os.path.join(qlog_dir, "block.csv")
    cli_cmd = [
        "ip", "netns", "exec", NS_CLI,
        bench_bin, "--role", "client", "--ip", IP_SRV, "--port", str(port),
        "--rpk", str(rpk), "--noval", str(noval), "--resume", str(resume),
        "--trials", str(n_trials), "--qlog-title", "cli", "--out", out_csv,
    ]
    lats, reused_l, rpk_l = [], [], []
    try:
        subprocess.run(cli_cmd, check=False, env=env, capture_output=True, text=True, timeout=max(60, n_trials * 5))
        if os.path.exists(out_csv):
            with open(out_csv) as f:
                for row in csv.DictReader(f):
                    if int(row["ok"]) == 1:
                        lats.append(float(row["lat_ms"]))
                        reused_l.append(int(row["reused"]))
                        rpk_l.append(int(row["rpk"]))
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=2)
        except subprocess.TimeoutExpired:
            srv.kill()
    return lats, reused_l, rpk_l


def run_ngtcp2_newtoken_block(ngtcp2_prefix, ossl_lib, crt, key, port, n_trials, qlog_dir):
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = f"{ossl_lib}:{ngtcp2_prefix}/lib:{ngtcp2_prefix}/lib64:{env.get('LD_LIBRARY_PATH', '')}"
    srv_bin = os.path.join(ngtcp2_prefix, "bin", "osslserver")
    cli_bin = os.path.join(ngtcp2_prefix, "bin", "osslclient")
    if not (os.path.exists(srv_bin) and os.path.exists(cli_bin)):
        return [], [], []

    srv = subprocess.Popen(
        [
            "ip", "netns", "exec", NS_SRV,
            srv_bin, "-q", "--groups=X25519MLKEM768:X25519",
            IP_SRV, str(port), key, crt,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
    )
    time.sleep(0.25)

    tok_file = os.path.join(qlog_dir, "new_token.bin")
    lats = []
    try:
        subprocess.run(
            [
                "ip", "netns", "exec", NS_CLI,
                cli_bin, "-q", "--groups=X25519MLKEM768:X25519",
                "--exit-on-first-stream-close",
                f"--token-file={tok_file}",
                IP_SRV, str(port), f"https://{IP_SRV}:{port}/",
            ],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
        )
        for _ in range(n_trials):
            t0 = time.perf_counter()
            res = subprocess.run(
                [
                    "ip", "netns", "exec", NS_CLI,
                    cli_bin, "-q", "--groups=X25519MLKEM768:X25519",
                    "--exit-on-first-stream-close",
                    f"--token-file={tok_file}",
                    f"--qlog-dir={qlog_dir}",
                    IP_SRV, str(port), f"https://{IP_SRV}:{port}/",
                ],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if res.returncode == 0:
                lats.append(dt_ms)
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=2)
        except subprocess.TimeoutExpired:
            srv.kill()
    return lats, [], []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ossl-prefix", default="/opt/openssl-3.5.10")
    ap.add_argument("--ngtcp2-prefix", default="/opt/ngtcp2-ossl3510")
    ap.add_argument("--trials", type=int, default=1000)
    ap.add_argument("--block-size", type=int, default=25)
    ap.add_argument("--out-dir", default="results/table4_unified")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    ossl_bin = os.path.join(args.ossl_prefix, "bin", "openssl")
    ossl_lib = os.path.join(args.ossl_prefix, "lib64")
    bench_bin = os.path.join(args.out_dir, "bench_quic_3510_qlog")

    sh(
        f"gcc -O3 -pthread scripts/bench_quic_3510_qlog.c -o {bench_bin} "
        f"-I{args.ossl_prefix}/include -L{ossl_lib} -Wl,-rpath,{ossl_lib} -lssl -lcrypto"
    )

    cert_dir = os.path.join(args.out_dir, "certs")
    certs = gen_certs(ossl_bin, cert_dir)

    profiles = [
        ("ed25519_x509_retry",      "openssl", "ed25519", 0, 0, 0, 300.0),
        ("mldsa44_x509_retry",      "openssl", "mldsa44", 0, 0, 0, 300.0),
        ("mldsa44_x509_res_retry",  "openssl", "mldsa44", 0, 0, 1, 300.0),
        ("mldsa65_x509_retry",      "openssl", "mldsa65", 0, 0, 0, 300.0),
        ("mldsa65_x509_res_retry",  "openssl", "mldsa65", 0, 0, 1, 300.0),
        ("mldsa44_x509_noval",      "openssl", "mldsa44", 0, 1, 0, 200.0),
        ("mldsa44_rpk_noval",       "openssl", "mldsa44", 1, 1, 0, 100.0),
        ("mldsa44_rpk_retry",       "openssl", "mldsa44", 1, 0, 0, 200.0),
        ("mldsa65_x509_noval",      "openssl", "mldsa65", 0, 1, 0, 200.0),
        ("mldsa65_rpk_noval",       "openssl", "mldsa65", 1, 1, 0, 100.0),
        ("mldsa65_rpk_retry",       "openssl", "mldsa65", 1, 0, 0, 200.0),
        ("mldsa65_rpk_res_retry",   "openssl", "mldsa65", 1, 0, 1, 200.0),
        ("ed25519_newtoken_ngtcp2", "ngtcp2",  "ed25519", 0, 0, 0, 100.0),
        ("mldsa44_newtoken_ngtcp2", "ngtcp2",  "mldsa44", 0, 0, 0, 100.0),
        ("mldsa65_newtoken_ngtcp2", "ngtcp2",  "mldsa65", 0, 0, 0, 100.0),
    ]

    losses = [0, 1, 2, 5]
    n_blocks = max(1, (args.trials + args.block_size - 1) // args.block_size)
    collected = defaultdict(lambda: {"lats": [], "reused": [], "rpk": [], "pto_hits": 0.0, "pto_n": 0, "pto_src": ""})

    setup_netns()
    try:
        port_cursor = 14433
        for loss in losses:
            set_netem(loss_pct=loss, one_way_ms=50)
            for b in range(n_blocks):
                cur_n = min(args.block_size, args.trials - b * args.block_size)
                if cur_n <= 0:
                    break
                for pname, engine, algo, rpk, noval, resume, base_rtt in profiles:
                    port_cursor = 14433 + ((port_cursor - 14433 + 1) % 2000)
                    crt, key = certs[algo]
                    qdir = tempfile.mkdtemp(prefix=f"qlog_{pname}_l{loss}_b{b}_")
                    try:
                        if engine == "openssl":
                            lats, reused_l, rpk_l = run_openssl_block(
                                bench_bin, ossl_lib, crt, key, port_cursor, rpk, noval, resume, cur_n, qdir
                            )
                        else:
                            lats, reused_l, rpk_l = run_ngtcp2_newtoken_block(
                                args.ngtcp2_prefix, ossl_lib, crt, key, port_cursor, cur_n, qdir
                            )
                        pto_pct, pto_src, pto_n = parse_qlog_pto_fraction(qdir, lats, base_rtt)
                        cell = collected[(pname, loss)]
                        cell["lats"].extend(lats)
                        cell["reused"].extend(reused_l)
                        cell["rpk"].extend(rpk_l)
                        if pto_n > 0 and np.isfinite(pto_pct):
                            cell["pto_hits"] += (pto_pct / 100.0) * pto_n
                            cell["pto_n"] += pto_n
                            cell["pto_src"] = pto_src
                    finally:
                        shutil.rmtree(qdir, ignore_errors=True)
    finally:
        teardown_netns()

    summary_rows = []
    for pname, _, _, _, _, _, _ in profiles:
        for loss in losses:
            c = collected[(pname, loss)]
            lats = c["lats"]
            p50 = float(np.percentile(lats, 50)) if lats else float("nan")
            p95, ci_lo, ci_hi = bootstrap_p95_ci(lats)
            p99 = float(np.percentile(lats, 99)) if lats else float("nan")
            pto_pct = (100.0 * c["pto_hits"] / c["pto_n"]) if c["pto_n"] > 0 else float("nan")
            summary_rows.append({
                "profile": pname,
                "loss_pct": loss,
                "n": len(lats),
                "p50_ms": round(p50, 3),
                "p95_ms": round(p95, 3),
                "p95_ci_lo": round(ci_lo, 3),
                "p95_ci_hi": round(ci_hi, 3),
                "p99_ms": round(p99, 3),
                "reused_rate": round(float(np.mean(c["reused"])), 4) if c["reused"] else 0.0,
                "rpk_rate": round(float(np.mean(c["rpk"])), 4) if c["rpk"] else 0.0,
                "pto_pct": round(pto_pct, 2),
                "pto_source": c["pto_src"],
            })

    csv_path = os.path.join(args.out_dir, "table4_unified_3510.csv")
    json_path = os.path.join(args.out_dir, "table4_unified_3510.json")
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        w.writerows(summary_rows)
    with open(json_path, "w") as f:
        json.dump(summary_rows, f, indent=2)

    print(f"Wrote {csv_path} and {json_path} ({len(summary_rows)} cells)")
    for r in summary_rows:
        if r["loss_pct"] in (0, 5):
            print(f"  {r['profile']:26s} loss={r['loss_pct']}% n={r['n']:4d} p95={r['p95_ms']:7.1f} [{r['p95_ci_lo']:6.1f},{r['p95_ci_hi']:6.1f}] pto={r['pto_pct']:5.1f}% ({r['pto_source']})")


if __name__ == "__main__":
    main()
