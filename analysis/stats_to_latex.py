import argparse
import csv
import glob
import json
import math
import os
import numpy as np
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

def t_ci95(vals):
    arr = np.asarray(vals, dtype=float)
    if len(arr) == 0:
        return 0.0, 0.0
    m = float(np.mean(arr))
    if len(arr) < 2:
        return m, 0.0
    se = float(np.std(arr, ddof=1)) / math.sqrt(len(arr))
    h = float(stats.t.ppf(0.975, df=len(arr) - 1)) * se
    return m, h

def bootstrap_p95_ci(vals, n_boot=2000, seed=7):
    rng = np.random.default_rng(seed)
    arr = np.asarray(vals, dtype=float)
    p95 = float(np.percentile(arr, 95))
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    boots = np.percentile(arr[idx], 95, axis=1)
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return p95, float(lo), float(hi)

def holm_bonferroni(pvals):
    m = len(pvals)
    order = np.argsort(pvals)
    adj = np.zeros(m)
    prev = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, pvals[idx] * (m - rank))
        val = max(val, prev)
        adj[idx] = val
        prev = val
    return adj

def load_shadow_scenario(base_dir, proofs):
    seed_dirs = sorted(glob.glob(os.path.join(base_dir, "seed_*")))
    p50s, p95s, p99s, dec_pcts = [], [], [], []
    home_push, home_pull, home_hdr, dc_push, dc_pull, dc_hdr = [], [], [], [], [], []
    verifies_list, dropped_list = [], []
    h_hist = np.zeros(7, dtype=float)
    for sd in seed_dirs:
        lats = []
        honest_total = 0
        decoded_total = 0
        hp, hpl, hh, dp, dpl, dh = [], [], [], [], [], []
        v_sum, d_sum = 0.0, 0.0
        for path in glob.glob(os.path.join(sd, "metrics", "node*.csv")):
            with open(path) as f:
                for row in csv.DictReader(f):
                    nid = int(row["node_id"])
                    is_dc = row["is_dc"] == "true"
                    is_byz = row["is_byz"] == "true"
                    if nid in (0, 1):
                        v_sum += float(row["verifies"])
                        d_sum += float(row["dropped"])
                    if nid == 0 or is_byz:
                        continue
                    honest_total += proofs
                    decoded_total += int(row["decodes"])
                    if row["p_lat_ms_csv"]:
                        lats.extend(float(x) for x in row["p_lat_ms_csv"].split(";"))
                    pb = float(row["push_bytes"])
                    plb = float(row["pull_bytes"])
                    hb = float(row["header_bytes"])
                    if is_dc:
                        dp.append(pb)
                        dpl.append(plb)
                        dh.append(hb)
                    else:
                        hp.append(pb)
                        hpl.append(plb)
                        hh.append(hb)
                    for h in range(7):
                        h_hist[h] += float(row[f"h{h}"])
        if lats:
            p50s.append(float(np.percentile(lats, 50)))
            p95s.append(float(np.percentile(lats, 95)))
            p99s.append(float(np.percentile(lats, 99)))
        if honest_total > 0:
            dec_pcts.append(100.0 * decoded_total / honest_total)
        verifies_list.append(v_sum / 2.0)
        dropped_list.append(d_sum / 2.0)
        denom = proofs * 262144.0
        if hp:
            home_push.append(float(np.mean(hp)) / denom)
            home_pull.append(float(np.mean(hpl)) / denom)
            home_hdr.append(float(np.mean(hh)) / denom)
        if dp:
            dc_push.append(float(np.mean(dp)) / denom)
            dc_pull.append(float(np.mean(dpl)) / denom)
            dc_hdr.append(float(np.mean(dh)) / denom)
    return {
        "p50": t_ci95(p50s),
        "p95": t_ci95(p95s),
        "p99": t_ci95(p99s),
        "p99_raw": p99s,
        "dec_pct": float(np.mean(dec_pcts)) if dec_pcts else 0.0,
        "verifies": t_ci95(verifies_list),
        "dropped": t_ci95(dropped_list),
        "home_total_x": float(np.mean(np.add(np.add(home_push, home_pull), home_hdr))) if home_push else 0.0,
        "home_push_x": float(np.mean(home_push)) if home_push else 0.0,
        "home_pull_x": float(np.mean(home_pull)) if home_pull else 0.0,
        "dc_total_x": float(np.mean(np.add(np.add(dc_push, dc_pull), dc_hdr))) if dc_push else 0.0,
        "dc_push_x": float(np.mean(dc_push)) if dc_push else 0.0,
        "dc_pull_x": float(np.mean(dc_pull)) if dc_pull else 0.0,
        "h_hist": (h_hist / max(1.0, float(np.sum(h_hist)))).tolist(),
    }

def plot_wan_p99(sim_csv, out_pdf):
    by_var = {}
    with open(sim_csv) as f:
        for r in csv.DictReader(f):
            v = r["variant"]
            by_var.setdefault(v, {"na": [], "as": []})
            by_var[v]["na"].append(float(r["na_eu_p99"]))
            by_var[v]["as"].append(float(r["as_oc_p99"]))
    order = [
        ("gossipsub_v12", "GossipSub\nv1.2"),
        ("gossipsub_v20", "GossipSub\nv2.0"),
        ("ethp2p_rs", "ethp2p-RS*"),
        ("woof_waggle", "WOOF/\nWaggle*"),
        ("full_qcast", "Q-Cast"),
        ("seacast", "SEACAST"),
    ]
    labels, na_m, na_ci, as_m, as_ci = [], [], [], [], []
    for k, lbl in order:
        if k not in by_var:
            continue
        m1, c1 = t_ci95(by_var[k]["na"])
        m2, c2 = t_ci95(by_var[k]["as"])
        labels.append(lbl)
        na_m.append(m1)
        na_ci.append(c1)
        as_m.append(m2)
        as_ci.append(c2)
    x = np.arange(len(labels))
    w = 0.36
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    ax.bar(x - w / 2, na_m, width=w, yerr=na_ci, capsize=3, color="#3A3A3A", edgecolor="black", label="NA / EU Home")
    ax.bar(x + w / 2, as_m, width=w, yerr=as_ci, capsize=3, color="#C8C8C8", edgecolor="black", hatch="///", label="Asia / Oceania Home")
    ax.axhline(1500.0, color="black", linestyle="--", linewidth=1.0, label="1.5 s reference")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.5)
    ax.set_ylabel("p99 Delivery Latency (ms)", fontsize=8.5)
    ax.legend(fontsize=7.5, frameon=True, facecolor="white")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(out_pdf)
    plt.close(fig)

def plot_ablation_grayscale(sim_csv, out_pdf):
    by_var = {}
    with open(sim_csv) as f:
        for r in csv.DictReader(f):
            v = r["variant"]
            by_var.setdefault(v, {"p99": [], "miss": []})
            by_var[v]["p99"].append(float(r["all_p99"]))
            by_var[v]["miss"].append(float(r["miss_pct"]))
    order = [
        ("full_qcast", "Full Q-Cast"),
        ("no_warm_pool", "No Warm Pool"),
        ("no_perigee", "No Perigee"),
        ("no_asymmetric_d8", "Homog. D=8"),
        ("no_amortize", "No Amort."),
        ("no_cut_through", "No Cut-Thru"),
        ("no_pull_20byz", "No Repair\n(20% Byz)"),
    ]
    labels, means, cis, misses = [], [], [], []
    for k, lbl in order:
        if k not in by_var:
            continue
        m, h = t_ci95(by_var[k]["p99"])
        labels.append(lbl)
        means.append(m)
        cis.append(h)
        misses.append(float(np.mean(by_var[k]["miss"])))
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.2, 4.4), sharex=True, gridspec_kw={"height_ratios": [2.2, 1.0]})
    x = np.arange(len(labels))
    bars = ax1.bar(x, means, yerr=cis, capsize=3, color="#4D4D4D", edgecolor="black", hatch="//")
    for b, m in zip(bars, means):
        ax1.text(b.get_x() + b.get_width() / 2.0, m + 55, f"{m:.0f}", ha="center", va="bottom",
                 fontsize=7.5, bbox=dict(facecolor="white", edgecolor="none", pad=1.0))
    ax1.set_ylabel("p99 Latency (ms)", fontsize=8.5)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    bars2 = ax2.bar(x, misses, color="#B0B0B0", edgecolor="black")
    for b, ms in zip(bars2, misses):
        ax2.text(b.get_x() + b.get_width() / 2.0, ms + 1.5, f"{ms:.1f}%", ha="center", va="bottom",
                 fontsize=7.5, bbox=dict(facecolor="white", edgecolor="none", pad=1.0))
    ax2.set_ylabel("Missed (%)", fontsize=8.5)
    ax2.set_ylim(0, max(45.0, max(misses) + 8.0))
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=7.5)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(out_pdf)
    plt.close(fig)

def plot_dos_from_csv(adv_csv, out_pdf):
    grouped = {}
    order = []
    with open(adv_csv) as f:
        for r in csv.DictReader(f):
            s = r["scenario"]
            if s not in grouped:
                grouped[s] = {"d": [], "c": []}
                order.append(s)
            grouped[s]["d"].append(float(r["deliv_pct"]))
            grouped[s]["c"].append(float(r["cpu_pct"]))
    deliv = [t_ci95(grouped[s]["d"])[0] for s in order]
    deliv_ci = [t_ci95(grouped[s]["d"])[1] for s in order]
    cpu = [t_ci95(grouped[s]["c"])[0] for s in order]
    cpu_ci = [t_ci95(grouped[s]["c"])[1] for s in order]
    y = np.arange(len(order))
    h = 0.36
    fig, ax = plt.subplots(figsize=(6.2, 4.0))
    b1 = ax.barh(y + h / 2, deliv, xerr=deliv_ci, height=h, color="#333333", edgecolor="black", label="Honest Delivery (%)")
    b2 = ax.barh(y - h / 2, cpu, xerr=cpu_ci, height=h, color="#D9D9D9", edgecolor="black", hatch="///", label="4-Core DC CPU (%)")
    for bars in (b1, b2):
        for b in bars:
            w = b.get_width()
            ax.text(w + 2.5, b.get_y() + b.get_height() / 2.0, f"{w:.1f}%", va="center", ha="left",
                    fontsize=7.5, bbox=dict(facecolor="white", edgecolor="none", pad=1.2))
    ax.set_yticks(y)
    ax.set_yticklabels(order, fontsize=7.5)
    ax.set_xlim(0, 120)
    ax.set_xlabel("Percentage (%)", fontsize=8.5)
    ax.legend(loc="lower right", fontsize=7.5, frameon=True, facecolor="white")
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(out_pdf)
    plt.close(fig)

def plot_netem_quic(netem_root, out_pdf):
    losses = [0, 1, 2, 5]
    series = [
        ("ed25519_cold", "Ed25519 Cold", "o", "-"),
        ("mldsa44_cold", "ML-DSA-44 Cold", "s", "-"),
        ("mldsa65_cold", "ML-DSA-65 Cold", "^", "--"),
        ("mldsa44_newtoken", "ML-DSA-44 NEW_TOKEN", "D", ":"),
        ("mldsa65_newtoken", "ML-DSA-65 NEW_TOKEN", "v", "-."),
    ]
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    plotted = False
    for prefix, lbl, mk, ls in series:
        xs, ys = [], []
        for l in losses:
            p = os.path.join(netem_root, f"{prefix}_{l}.csv")
            if not os.path.isfile(p):
                continue
            vals = [float(r["latency_ms"]) for r in csv.DictReader(open(p))]
            if vals:
                xs.append(l)
                ys.append(float(np.percentile(vals, 95)))
        if xs:
            ax.plot(xs, ys, marker=mk, linestyle=ls, color="black", label=lbl)
            plotted = True
    if plotted:
        ax.set_xlabel("Symmetric Packet Loss (%)", fontsize=8.5)
        ax.set_ylabel("p95 Handshake Latency (ms)", fontsize=8.5)
        ax.set_xticks(losses)
        ax.legend(fontsize=7.0, frameon=True, facecolor="white")
        ax.grid(True, linestyle="--", alpha=0.4)
        plt.tight_layout()
        plt.savefig(out_pdf)
    plt.close(fig)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shadow-root", required=True)
    ap.add_argument("--netem-root", required=True)
    ap.add_argument("--sim-csv", required=True)
    ap.add_argument("--adv-csv", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    scenarios = [
        ("qcast_50_25_1p", 1), ("seacast_50_25_1p", 1), ("gossipsub_50_25_1p", 1),
        ("gossipsub_v2_50_25_1p", 1),
        ("qcast_50_25_4p", 4), ("seacast_50_25_4p", 4),
        ("qcast_30_15_4p", 4), ("seacast_30_15_4p", 4),
        ("qcast_50_25_8p", 8), ("seacast_50_25_8p", 8),
        ("qcast_30_15_8p", 8), ("seacast_30_15_8p", 8),
        ("qcast_50_25_1p_byz33", 1),
        ("sybil_nogate", 4), ("sybil_gate_multi", 4), ("sybil_gate_same", 4),
    ]
    res = {}
    for name, pr in scenarios:
        d = os.path.join(args.shadow_root, name)
        if os.path.isdir(d):
            res[name] = load_shadow_scenario(d, pr)

    family_pairs = [
        ("4p_50_25", "qcast_50_25_4p", "seacast_50_25_4p"),
        ("4p_30_15", "qcast_30_15_4p", "seacast_30_15_4p"),
        ("8p_50_25", "qcast_50_25_8p", "seacast_50_25_8p"),
        ("8p_30_15", "qcast_30_15_8p", "seacast_30_15_8p"),
    ]
    raw_ps, valid_labels = [], []
    for lbl, a, b in family_pairs:
        if a in res and b in res and len(res[a]["p99_raw"]) >= 2 and len(res[b]["p99_raw"]) >= 2:
            _, p = stats.ttest_ind(res[a]["p99_raw"], res[b]["p99_raw"], equal_var=False)
            raw_ps.append(float(p))
            valid_labels.append(lbl)
    adj_ps = holm_bonferroni(raw_ps) if raw_ps else []

    tex_path = os.path.join(args.out_dir, "generated_tables.tex")
    with open(tex_path, "w") as out:
        for name, r in res.items():
            key = name.replace("_", "")
            out.write(f"\\newcommand{{\\{key}dec}}{{{r['dec_pct']:.1f}\\%}}\n")
            out.write(f"\\newcommand{{\\{key}p50}}{{{r['p50'][0]:.0f} \\pm {r['p50'][1]:.0f}}}\n")
            out.write(f"\\newcommand{{\\{key}p95}}{{{r['p95'][0]:.0f} \\pm {r['p95'][1]:.0f}}}\n")
            out.write(f"\\newcommand{{\\{key}p99}}{{{r['p99'][0]:.0f} \\pm {r['p99'][1]:.0f}}}\n")
            out.write(f"\\newcommand{{\\{key}home}}{{{r['home_total_x']:.2f}\\times}}\n")
            out.write(f"\\newcommand{{\\{key}dc}}{{{r['dc_total_x']:.2f}\\times}}\n")
            out.write(f"\\newcommand{{\\{key}dcpush}}{{{r['dc_push_x']:.2f}\\times}}\n")
            out.write(f"\\newcommand{{\\{key}dcpull}}{{{r['dc_pull_x']:.2f}\\times}}\n")
            out.write(f"\\newcommand{{\\{key}verifies}}{{{r['verifies'][0]:.1f} \\pm {r['verifies'][1]:.1f}}}\n")
        for lbl, rp, apv in zip(valid_labels, raw_ps, adj_ps):
            k = lbl.replace("_", "")
            out.write(f"\\newcommand{{\\padj{k}}}{{{apv:.4f}}}\n")
            out.write(f"\\newcommand{{\\praw{k}}}{{{rp:.4f}}}\n")
        for path in sorted(glob.glob(os.path.join(args.netem_root, "*.csv"))):
            base = os.path.splitext(os.path.basename(path))[0]
            if base.startswith("wire_dos_"):
                continue
            vals = [float(row["latency_ms"]) for row in csv.DictReader(open(path))]
            if vals:
                p95, lo, hi = bootstrap_p95_ci(vals)
                k = base.replace("_", "")
                out.write(f"\\newcommand{{\\quic{k}}}{{{p95:.1f} [{lo:.1f}, {hi:.1f}]}}\n")

    with open(os.path.join(args.out_dir, "summary.json"), "w") as jf:
        json.dump({"shadow": res, "holm_p": dict(zip(valid_labels, adj_ps))}, jf, indent=2)

    if os.path.isfile(args.sim_csv):
        plot_wan_p99(args.sim_csv, os.path.join(args.out_dir, "fig3_wan_latency_p99.pdf"))
        plot_ablation_grayscale(args.sim_csv, os.path.join(args.out_dir, "fig6_ablation.pdf"))
    if os.path.isfile(args.adv_csv):
        plot_dos_from_csv(args.adv_csv, os.path.join(args.out_dir, "fig7_dos_stress.pdf"))
    if os.path.isdir(args.netem_root):
        plot_netem_quic(args.netem_root, os.path.join(args.out_dir, "fig5_quic_netem.pdf"))

if __name__ == "__main__":
    main()
