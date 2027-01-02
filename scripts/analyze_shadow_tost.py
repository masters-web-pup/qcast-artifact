#!/usr/bin/env python3
"""
Analyze Q-Cast 20-seed Shadow artifact archives (or extracted directories).

Produces:
  - shadow_summary.csv / shadow_summary.json
  - paired_tost_results.csv / paired_tost_results.json
  - paired_comparisons.csv / paired_comparisons.json
  - sybil_audit.csv
  - shadow_tables.tex (zero-comment LaTeX tables)

Requires: numpy, scipy
Usage:
  python3 scripts/analyze_shadow_tost.py \
      --input shadow_full_results.zip \
      --out-dir analysis_out \
      --delta-ms 50.0 \
      --delta-pct 5.0 \
      --alpha 0.05 \
      --untr-budget 4
"""

import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import zipfile
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy import stats


class ArtifactReader:
    """Unified read-only interface for either a .zip archive or a directory."""

    def __init__(self, path: str):
        self.path = path
        self.is_zip = os.path.isfile(path) and zipfile.is_zipfile(path)
        self._zf = zipfile.ZipFile(path, "r") if self.is_zip else None
        if self.is_zip:
            self._files = [n for n in self._zf.namelist() if not n.endswith("/")]
        else:
            root = Path(path)
            self._files = [
                str(p.relative_to(root)).replace(os.sep, "/")
                for p in root.rglob("*")
                if p.is_file()
            ]

    def files(self):
        return self._files

    def read_text(self, relpath: str) -> str:
        if self.is_zip:
            return self._zf.read(relpath).decode("utf-8", errors="replace")
        with open(os.path.join(self.path, relpath), "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    def close(self):
        if self._zf is not None:
            self._zf.close()


SEED_PATH_RE = re.compile(r"^(?:.*/)?([^/]+)/seed_(\d+)/(.+)$")


def parse_yaml_meta(yaml_text: str) -> dict:
    meta = {
        "mode": None,
        "proofs": 1,
        "slots": 1,
        "home_down": None,
        "home_up": None,
        "sybil_count": 0,
        "sybil_prefixes": set(),
        "node_regions": {},
    }
    cur_host = None
    for raw in yaml_text.splitlines():
        line = raw.strip()
        m_host = re.match(r"^(node\d+|sybil\d+):$", line)
        if m_host:
            cur_host = m_host.group(1)
            continue
        if cur_host and cur_host.startswith("node") and line.startswith("network_node_id:"):
            try:
                nid = int(cur_host[4:])
                meta["node_regions"][nid] = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        if line.startswith("args:"):
            if "-id=0 " in line:
                m = re.search(r"-mode=(\S+)", line)
                if m:
                    meta["mode"] = m.group(1).strip('"')
                m = re.search(r"-proofs=(\d+)", line)
                if m:
                    meta["proofs"] = int(m.group(1))
                m = re.search(r"-slots=(\d+)", line)
                if m:
                    meta["slots"] = int(m.group(1))
            if "-sybil=true" in line:
                meta["sybil_count"] += 1
                m = re.search(r"-listen=(\d+\.\d+\.\d+)\.\d+:\d+", line)
                if m:
                    meta["sybil_prefixes"].add(m.group(1) + ".0/24")
        if cur_host and cur_host.startswith("node") and meta["home_down"] is None:
            if line.startswith("bandwidth_down:") and "Mbit" in line:
                m = re.search(r"(\d+)\s*Mbit", line)
                if m:
                    meta["home_down"] = int(m.group(1))
        if cur_host and cur_host.startswith("node") and meta["home_up"] is None:
            if line.startswith("bandwidth_up:") and "Mbit" in line:
                m = re.search(r"(\d+)\s*Mbit", line)
                if m:
                    meta["home_up"] = int(m.group(1))
    meta["sybil_prefix_count"] = len(meta["sybil_prefixes"])
    meta["sybil_prefixes"] = sorted(meta["sybil_prefixes"])
    return meta


def topology_digests(reader: ArtifactReader, peer_files: list, node_regions: dict):
    edges = []
    for pf in sorted(peer_files):
        m = re.search(r"node(\d+)\.json$", pf)
        if not m:
            continue
        u = int(m.group(1))
        peers = json.loads(reader.read_text(pf))
        nbrs = sorted(int(p["id"]) for p in peers)
        edges.append((u, nbrs))
    edges.sort(key=lambda x: x[0])
    edge_hash = hashlib.sha256(
        json.dumps(edges, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    regs = sorted((u, int(r)) for u, r in node_regions.items())
    reg_hash = hashlib.sha256(
        json.dumps(regs, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16] if regs else ""
    return edge_hash, reg_hash


def bootstrap_mean_ci(values, n_boot: int = 5000, ci: float = 0.95, seed: int = 42):
    arr = np.asarray(values, dtype=float)
    arr = arr[np.isfinite(arr)]
    if len(arr) == 0:
        return float("nan"), float("nan"), float("nan")
    mean_v = float(np.mean(arr))
    if len(arr) == 1:
        return mean_v, mean_v, mean_v
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    means = np.mean(arr[idx], axis=1)
    alpha = (1.0 - ci) / 2.0
    lo = float(np.percentile(means, 100.0 * alpha))
    hi = float(np.percentile(means, 100.0 * (1.0 - alpha)))
    return mean_v, lo, hi


def load_artifact(input_path: str):
    reader = ArtifactReader(input_path)
    grouped = defaultdict(lambda: {"metrics": [], "peers": [], "yaml": None})
    try:
        for rel in reader.files():
            m = SEED_PATH_RE.match(rel)
            if not m:
                continue
            scen, seed_str, tail = m.group(1), m.group(2), m.group(3)
            seed = int(seed_str)
            entry = grouped[(scen, seed)]
            if re.match(r"^metrics/node\d+\.csv$", tail):
                entry["metrics"].append(rel)
            elif re.match(r"^peers/node\d+\.json$", tail):
                entry["peers"].append(rel)
            elif tail == "shadow.yaml":
                entry["yaml"] = rel

        records = {}
        for (scen, seed), entry in sorted(grouped.items()):
            if not entry["metrics"]:
                continue
            meta = parse_yaml_meta(reader.read_text(entry["yaml"])) if entry["yaml"] else {
                "mode": None, "proofs": 1, "slots": 1, "home_down": None, "home_up": None,
                "sybil_count": 0, "sybil_prefix_count": 0, "sybil_prefixes": [], "node_regions": {},
            }
            if entry["peers"]:
                edge_hash, reg_hash = topology_digests(reader, entry["peers"], meta["node_regions"])
            else:
                edge_hash, reg_hash = "", ""

            lats = []
            honest_nodes = 0
            honest_decoded_any = 0
            honest_decodes_total = 0
            h0_sum = 0
            hall_sum = 0
            egress_honest = []
            push_honest = []
            pull_honest = []
            hdr_honest = []
            ctrl_honest = []
            hub_stats = {}

            for mf in entry["metrics"]:
                text = reader.read_text(mf)
                for r in csv.DictReader(io.StringIO(text)):
                    nid = int(r["node_id"])
                    is_byz = r["is_byz"].strip().lower() == "true"
                    push_b = int(r["push_bytes"])
                    pull_b = int(r["pull_bytes"])
                    hdr_b = int(r["header_bytes"])
                    ctrl_b = int(r["control_bytes"])
                    egress_b = push_b + pull_b + hdr_b + ctrl_b
                    verifs = int(r["verifies"])
                    drops = int(r["dropped"])
                    s_verifs = int(r["stark_verifies"])
                    s_drops = int(r["stark_dropped"])
                    h0 = int(r["h0"])
                    hall = sum(int(r[f"h{k}"]) for k in range(7))
                    h0_sum += h0
                    hall_sum += hall

                    if nid in (0, 1):
                        hub_stats[nid] = {
                            "verifies": verifs,
                            "dropped": drops,
                            "stark_verifies": s_verifs,
                            "stark_dropped": s_drops,
                            "is_byz": is_byz,
                            "is_dc": r["is_dc"].strip().lower() == "true",
                        }

                    if is_byz or nid == 0:
                        continue

                    honest_nodes += 1
                    dec = int(r["decodes"])
                    honest_decodes_total += dec
                    if dec > 0:
                        honest_decoded_any += 1
                    egress_honest.append(egress_b)
                    push_honest.append(push_b)
                    pull_honest.append(pull_b)
                    hdr_honest.append(hdr_b)
                    ctrl_honest.append(ctrl_b)
                    if r["p_lat_ms_csv"]:
                        lats.extend(float(x) for x in r["p_lat_ms_csv"].split(";") if x.strip())

            expected_decodes = honest_nodes * meta["proofs"] * meta["slots"]
            dec_pct_exact = (100.0 * honest_decodes_total / expected_decodes) if expected_decodes > 0 else float("nan")
            dec_pct_any = (100.0 * honest_decoded_any / honest_nodes) if honest_nodes > 0 else float("nan")
            h0_pct = (100.0 * h0_sum / hall_sum) if hall_sum > 0 else 0.0

            lat_arr = np.asarray(lats, dtype=float)
            p50 = float(np.percentile(lat_arr, 50)) if len(lat_arr) else float("nan")
            p95 = float(np.percentile(lat_arr, 95)) if len(lat_arr) else float("nan")
            p99 = float(np.percentile(lat_arr, 99)) if len(lat_arr) else float("nan")

            records[(scen, seed)] = {
                "scenario": scen,
                "seed": seed,
                "edge_hash": edge_hash,
                "region_hash": reg_hash,
                "mode": meta["mode"],
                "proofs": meta["proofs"],
                "slots": meta["slots"],
                "home_down": meta["home_down"],
                "home_up": meta["home_up"],
                "sybil_count": meta["sybil_count"],
                "sybil_prefix_count": meta["sybil_prefix_count"],
                "honest_nodes": honest_nodes,
                "expected_decodes": expected_decodes,
                "actual_decodes": honest_decodes_total,
                "decode_pct": dec_pct_exact,
                "decode_any_pct": dec_pct_any,
                "n_lat_samples": len(lat_arr),
                "raw_lats": lats,
                "p50_ms": p50,
                "p95_ms": p95,
                "p99_ms": p99,
                "h0_pct": h0_pct,
                "egress_mib_per_node": float(np.mean(egress_honest)) / (1024 ** 2) if egress_honest else 0.0,
                "push_mib_per_node": float(np.mean(push_honest)) / (1024 ** 2) if push_honest else 0.0,
                "pull_mib_per_node": float(np.mean(pull_honest)) / (1024 ** 2) if pull_honest else 0.0,
                "hdr_kib_per_node": float(np.mean(hdr_honest)) / 1024.0 if hdr_honest else 0.0,
                "ctrl_kib_per_node": float(np.mean(ctrl_honest)) / 1024.0 if ctrl_honest else 0.0,
                "hub0_verifies": hub_stats.get(0, {}).get("verifies", None),
                "hub0_dropped": hub_stats.get(0, {}).get("dropped", None),
                "hub1_verifies": hub_stats.get(1, {}).get("verifies", None),
                "hub1_dropped": hub_stats.get(1, {}).get("dropped", None),
                "hub1_is_byz": hub_stats.get(1, {}).get("is_byz", False),
            }
    finally:
        reader.close()
    return records


def paired_tost(x_ref, x_test, delta: float, alpha: float = 0.05):
    """
    Parametric paired Two One-Sided Tests (TOST) + Wilcoxon signed-rank TOST.
    Difference is d = x_test - x_ref; equivalence holds iff -delta < mu_d < +delta.
    """
    x_ref_a = np.asarray(x_ref, dtype=float)
    x_test_a = np.asarray(x_test, dtype=float)
    mask = np.isfinite(x_ref_a) & np.isfinite(x_test_a)
    d = x_test_a[mask] - x_ref_a[mask]
    n = len(d)
    if n < 2:
        return None

    mean_d = float(np.mean(d))
    sd_d = float(np.std(d, ddof=1))
    se_d = sd_d / math.sqrt(n)
    df = n - 1
    t_crit_ci = float(stats.t.ppf(1.0 - alpha, df))
    ci_lo = mean_d - t_crit_ci * se_d
    ci_hi = mean_d + t_crit_ci * se_d

    t_crit_95 = float(stats.t.ppf(1.0 - alpha / 2.0, df))
    ci95_lo = mean_d - t_crit_95 * se_d
    ci95_hi = mean_d + t_crit_95 * se_d

    if se_d == 0.0:
        if abs(mean_d) < delta:
            t1, p1, t2, p2 = float("inf"), 0.0, float("-inf"), 0.0
        else:
            t1 = float("inf") if mean_d > -delta else float("-inf")
            p1 = 0.0 if mean_d > -delta else 1.0
            t2 = float("-inf") if mean_d < delta else float("inf")
            p2 = 0.0 if mean_d < delta else 1.0
        p_diff = 0.0 if mean_d != 0.0 else 1.0
    else:
        t1 = (mean_d - (-delta)) / se_d
        p1 = float(stats.t.sf(t1, df))
        t2 = (mean_d - delta) / se_d
        p2 = float(stats.t.cdf(t2, df))
        t_diff = mean_d / se_d
        p_diff = float(2.0 * stats.t.sf(abs(t_diff), df))

    p_tost = max(p1, p2)
    equiv_t = bool(p_tost < alpha and ci_lo > -delta and ci_hi < delta)

    d_low = d + delta
    d_high = d - delta
    try:
        w1_p = 0.0 if (np.all(d_low > 0) and n >= 5) else float(stats.wilcoxon(d_low, alternative="greater").pvalue)
    except ValueError:
        w1_p = 1.0
    try:
        w2_p = 0.0 if (np.all(d_high < 0) and n >= 5) else float(stats.wilcoxon(d_high, alternative="less").pvalue)
    except ValueError:
        w2_p = 1.0
    p_tost_wilcox = max(w1_p, w2_p)
    equiv_w = bool(p_tost_wilcox < alpha)

    try:
        p_wilcox_diff = 1.0 if np.all(d == 0) else float(stats.wilcoxon(d, alternative="two-sided").pvalue)
    except ValueError:
        p_wilcox_diff = 1.0

    return {
        "n_pairs": n,
        "mean_ref": round(float(np.mean(x_ref_a[mask])), 3),
        "mean_test": round(float(np.mean(x_test_a[mask])), 3),
        "mean_diff": round(mean_d, 3),
        "sd_diff": round(sd_d, 3),
        "se_diff": round(se_d, 3),
        "delta": round(delta, 3),
        "ci_tost_lo": round(ci_lo, 3),
        "ci_tost_hi": round(ci_hi, 3),
        "ci95_lo": round(ci95_lo, 3),
        "ci95_hi": round(ci95_hi, 3),
        "t_lower": round(t1, 4) if math.isfinite(t1) else str(t1),
        "p_lower": float(f"{p1:.4e}"),
        "t_upper": round(t2, 4) if math.isfinite(t2) else str(t2),
        "p_upper": float(f"{p2:.4e}"),
        "p_tost": float(f"{p_tost:.4e}"),
        "equiv_param": equiv_t,
        "p_tost_wilcox": float(f"{p_tost_wilcox:.4e}"),
        "equiv_wilcox": equiv_w,
        "p_diff_t": float(f"{p_diff:.4e}"),
        "p_diff_wilcox": float(f"{p_wilcox_diff:.4e}"),
    }


def auto_discover_tost_pairs(scenarios: list):
    scen_set = set(scenarios)
    pairs = []
    for s in sorted(scenarios):
        if "50_25" in s:
            partner = s.replace("50_25", "30_15")
            if partner in scen_set:
                pairs.append((s, partner))
    return pairs


def auto_discover_baseline_pairs(scenarios: list):
    scen_set = set(scenarios)
    pairs = []
    for s in sorted(scenarios):
        if s.startswith("qcast_"):
            suffix = s[len("qcast_"):]
            for base in ("seacast", "gossipsub_v2", "gossipsub"):
                partner = f"{base}_{suffix}"
                if partner in scen_set:
                    pairs.append((partner, s))
    return pairs


def tex_escape(s: str) -> str:
    return s.replace("_", r"\_")


def fmt_p_tex(p: float) -> str:
    if p < 1e-3:
        return r"$<0.001$"
    return f"{p:.3f}"


def write_latex_tables(
    out_path: str,
    summary_rows: list,
    tost_rows: list,
    comp_rows: list,
    sybil_rows: list,
    alpha: float,
):
    lines = []
    lines.append(r"\begin{table*}[t]")
    lines.append(r"\centering")
    lines.append(r"\small")
    lines.append(r"\caption{Shadow 100-Node Paired-Seed Summary (Seed-Level Means with 95\% Bootstrap CIs)}")
    lines.append(r"\label{tab:shadow-summary}")
    lines.append(r"\begin{tabular}{lrrrrrrr}")
    lines.append(r"\toprule")
    lines.append(r"Scenario & Seeds & Decode (\%) & p50 (ms) & p95 (ms) & p99 (ms) [95\% CI] & $H{=}0$ (\%) & Egress (MiB/node) \\")
    lines.append(r"\midrule")
    for r in summary_rows:
        lines.append(
            f"{tex_escape(r['scenario'])} & {r['n_seeds']} & "
            f"{r['decode_mean_pct']:.2f} (min {r['decode_min_pct']:.2f}) & "
            f"{r['p50_mean_ms']:.1f} & {r['p95_mean_ms']:.1f} & "
            f"{r['p99_mean_ms']:.1f} [{r['p99_ci95_lo']:.1f}, {r['p99_ci95_hi']:.1f}] & "
            f"{r['h0_mean_pct']:.1f} & {r['egress_mib_mean']:.2f} \\\\"
        )
    lines.append(r"\bottomrule")
    lines.append(r"\end{tabular}")
    lines.append(r"\end{table*}")
    lines.append("")

    if tost_rows:
        ci_pct = int(round((1.0 - 2.0 * alpha) * 100))
        lines.append(r"\begin{table*}[t]")
        lines.append(r"\centering")
        lines.append(r"\small")
        lines.append(rf"\caption{{Paired-Seed TOST Equivalence Tests ($\alpha={alpha}$): Difference $d = B - A$}}")
        lines.append(r"\label{tab:shadow-tost}")
        lines.append(r"\begin{tabular}{llrrrrrl}")
        lines.append(r"\toprule")
        lines.append(rf"Pair ($A$ vs.\ $B$) & Metric & $n$ & $\bar{{d}}$ & {ci_pct}\% CI & $\pm\Delta$ & $p_{{\mathrm{{TOST}}}}$ & Verdict \\")
        lines.append(r"\midrule")
        for r in tost_rows:
            verdict = "Equiv." if r["equiv_param"] else "Not equiv."
            pair_lbl = f"{tex_escape(r['ref'])} vs.\\ {tex_escape(r['test'])}"
            lines.append(
                f"{pair_lbl} & {tex_escape(r['metric'])} ({tex_escape(r['margin_kind'])}) & {r['n_pairs']} & "
                f"{r['mean_diff']:+.2f} & [{r['ci_tost_lo']:+.2f}, {r['ci_tost_hi']:+.2f}] & "
                rf"$\pm${r['delta']:.2f} & {fmt_p_tex(r['p_tost'])} & {verdict} \\"
            )
        lines.append(r"\bottomrule")
        lines.append(r"\end{tabular}")
        lines.append(r"\end{table*}")
        lines.append("")

    if comp_rows:
        lines.append(r"\begin{table*}[t]")
        lines.append(r"\centering")
        lines.append(r"\small")
        lines.append(r"\caption{Paired-Seed Baseline Comparisons ($\bar{d} = \text{Q-Cast} - \text{Baseline}$)}")
        lines.append(r"\label{tab:shadow-baselines}")
        lines.append(r"\begin{tabular}{llrrrrrr}")
        lines.append(r"\toprule")
        lines.append(r"Baseline vs.\ Q-Cast & Metric & $n$ & $\bar{d}$ & 95\% CI & $p_t$ & $p_W$ & Base / Q-Cast \\")
        lines.append(r"\midrule")
        for r in comp_rows:
            pair_lbl = f"{tex_escape(r['baseline'])} vs.\\ {tex_escape(r['qcast'])}"
            lines.append(
                f"{pair_lbl} & {tex_escape(r['metric'])} & {r['n_pairs']} & "
                f"{r['mean_diff_q_minus_b']:+.2f} & [{r['ci95_lo']:+.2f}, {r['ci95_hi']:+.2f}] & "
                f"{fmt_p_tex(r['p_diff_t'])} & {fmt_p_tex(r['p_diff_wilcox'])} & "
                f"{r['mean_baseline']:.2f} / {r['mean_qcast']:.2f} \\\\"
            )
        lines.append(r"\bottomrule")
        lines.append(r"\end{tabular}")
        lines.append(r"\end{table*}")
        lines.append("")

    if sybil_rows:
        lines.append(r"\begin{table}[t]")
        lines.append(r"\centering")
        lines.append(r"\small")
        lines.append(r"\caption{Sybil Admission-Gate Verification Audit Against $V_{\max}(\mathrm{hub})$}")
        lines.append(r"\label{tab:sybil-audit}")
        lines.append(r"\begin{tabular}{lrrrrrc}")
        lines.append(r"\toprule")
        lines.append(r"Scenario & Seed & Hub0 (v / bound) & Hub1 (v / bound) & Drop0 & Drop1 & OK \\")
        lines.append(r"\midrule")
        for r in sybil_rows:
            ok = "Yes" if r["both_within_bound"] else "No"
            lines.append(
                f"{tex_escape(r['scenario'])} & {r['seed']} & "
                f"{r['hub0_verifies']} / {r['hub0_vmax']} & "
                f"{r['hub1_verifies']} / {r['hub1_vmax']} & "
                f"{r['hub0_dropped']} & {r['hub1_dropped']} & {ok} \\\\"
            )
        lines.append(r"\bottomrule")
        lines.append(r"\end{tabular}")
        lines.append(r"\end{table}")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="Path to Shadow artifact .zip or extracted directory")
    ap.add_argument("--out-dir", default="analysis_out")
    ap.add_argument("--pair", action="append", default=[], help="Explicit TOST pair REF:TEST (repeatable)")
    ap.add_argument("--baseline-pair", action="append", default=[], help="Explicit diff pair BASELINE:QCAST (repeatable)")
    ap.add_argument("--delta-ms", type=float, default=50.0, help="Absolute latency equivalence margin in ms")
    ap.add_argument("--delta-pct", type=float, default=5.0, help="Relative equivalence margin (pct of reference mean)")
    ap.add_argument("--delta-decode-pp", type=float, default=0.5, help="Decode-rate equivalence margin in percentage points")
    ap.add_argument("--alpha", type=float, default=0.05, help="TOST significance level (90pct CI when alpha=0.05)")
    ap.add_argument("--untr-budget", type=int, default=4, help="B_untr per (slot, prefix)")
    ap.add_argument("--n-boot", type=int, default=5000)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    records = load_artifact(args.input)
    if not records:
        raise SystemExit(f"No metrics/node*.csv files found under {args.input}")

    by_scen = defaultdict(dict)
    for (scen, seed), rec in records.items():
        by_scen[scen][seed] = rec
    scenarios = sorted(by_scen.keys())

    summary_rows = []
    sybil_rows = []
    for scen in scenarios:
        seed_recs = [by_scen[scen][s] for s in sorted(by_scen[scen].keys())]
        p50_m, p50_lo, p50_hi = bootstrap_mean_ci([r["p50_ms"] for r in seed_recs], args.n_boot)
        p95_m, p95_lo, p95_hi = bootstrap_mean_ci([r["p95_ms"] for r in seed_recs], args.n_boot)
        p99_m, p99_lo, p99_hi = bootstrap_mean_ci([r["p99_ms"] for r in seed_recs], args.n_boot)
        dec_vals = np.array([r["decode_pct"] for r in seed_recs], dtype=float)
        pooled_lats = [x for r in seed_recs for x in r["raw_lats"]]
        pooled_p50 = float(np.percentile(pooled_lats, 50)) if pooled_lats else float("nan")
        pooled_p95 = float(np.percentile(pooled_lats, 95)) if pooled_lats else float("nan")
        pooled_p99 = float(np.percentile(pooled_lats, 99)) if pooled_lats else float("nan")

        h0_vals = [r["h0_pct"] for r in seed_recs]
        eg_vals = [r["egress_mib_per_node"] for r in seed_recs]
        push_vals = [r["push_mib_per_node"] for r in seed_recs]
        pull_vals = [r["pull_mib_per_node"] for r in seed_recs]
        hdr_vals = [r["hdr_kib_per_node"] for r in seed_recs]
        ctrl_vals = [r["ctrl_kib_per_node"] for r in seed_recs]
        h0v = [r["hub0_verifies"] for r in seed_recs if r["hub0_verifies"] is not None]
        h1v = [r["hub1_verifies"] for r in seed_recs if r["hub1_verifies"] is not None]

        summary_rows.append({
            "scenario": scen,
            "n_seeds": len(seed_recs),
            "proofs": seed_recs[0]["proofs"],
            "slots": seed_recs[0]["slots"],
            "sybils": seed_recs[0]["sybil_count"],
            "sybil_prefixes": seed_recs[0]["sybil_prefix_count"],
            "decode_mean_pct": round(float(np.nanmean(dec_vals)), 3),
            "decode_min_pct": round(float(np.nanmin(dec_vals)), 3),
            "p50_mean_ms": round(p50_m, 2),
            "p50_ci95_lo": round(p50_lo, 2),
            "p50_ci95_hi": round(p50_hi, 2),
            "p95_mean_ms": round(p95_m, 2),
            "p95_ci95_lo": round(p95_lo, 2),
            "p95_ci95_hi": round(p95_hi, 2),
            "p99_mean_ms": round(p99_m, 2),
            "p99_ci95_lo": round(p99_lo, 2),
            "p99_ci95_hi": round(p99_hi, 2),
            "pooled_p50_ms": round(pooled_p50, 2),
            "pooled_p95_ms": round(pooled_p95, 2),
            "pooled_p99_ms": round(pooled_p99, 2),
            "h0_mean_pct": round(float(np.mean(h0_vals)), 2),
            "egress_mib_mean": round(float(np.mean(eg_vals)), 3),
            "push_mib_mean": round(float(np.mean(push_vals)), 3),
            "pull_mib_mean": round(float(np.mean(pull_vals)), 3),
            "hdr_kib_mean": round(float(np.mean(hdr_vals)), 2),
            "ctrl_kib_mean": round(float(np.mean(ctrl_vals)), 2),
            "hub0_verifies_mean": round(float(np.mean(h0v)), 2) if h0v else None,
            "hub1_verifies_mean": round(float(np.mean(h1v)), 2) if h1v else None,
        })

        for r in seed_recs:
            if r["sybil_count"] > 0:
                n_honest_origin = 0
                n_honest_hub1 = r["proofs"] * r["slots"]
                sybil_cap = r["slots"] * args.untr_budget * r["sybil_prefix_count"]
                vmax0 = n_honest_origin + sybil_cap
                vmax1 = n_honest_hub1 + sybil_cap
                h0_ok = r["hub0_verifies"] is not None and r["hub0_verifies"] <= vmax0
                h1_ok = r["hub1_verifies"] is not None and r["hub1_verifies"] <= vmax1
                sybil_rows.append({
                    "scenario": scen,
                    "seed": r["seed"],
                    "slots": r["slots"],
                    "proofs": r["proofs"],
                    "prefixes": r["sybil_prefix_count"],
                    "untr_budget": args.untr_budget,
                    "hub0_verifies": r["hub0_verifies"],
                    "hub0_vmax": vmax0,
                    "hub0_dropped": r["hub0_dropped"],
                    "hub1_verifies": r["hub1_verifies"],
                    "hub1_vmax": vmax1,
                    "hub1_dropped": r["hub1_dropped"],
                    "both_within_bound": h0_ok and h1_ok,
                })

    if args.pair:
        tost_pairs = [tuple(p.split(":", 1)) for p in args.pair]
    else:
        tost_pairs = auto_discover_tost_pairs(scenarios)

    tost_rows = []
    for ref, test in tost_pairs:
        if ref not in by_scen or test not in by_scen:
            print(f"[WARN] Skipping missing TOST pair: {ref} vs {test}")
            continue
        common_seeds = sorted(set(by_scen[ref].keys()) & set(by_scen[test].keys()))
        if len(common_seeds) < 2:
            print(f"[WARN] Skipping TOST pair {ref} vs {test}: fewer than 2 shared seeds")
            continue
        edge_matches = sum(
            1
            for s in common_seeds
            if by_scen[ref][s]["edge_hash"]
            and by_scen[ref][s]["edge_hash"] == by_scen[test][s]["edge_hash"]
        )
        reg_matches = sum(
            1
            for s in common_seeds
            if by_scen[ref][s]["region_hash"]
            and by_scen[ref][s]["region_hash"] == by_scen[test][s]["region_hash"]
        )
        for metric in ("p50_ms", "p95_ms", "p99_ms", "decode_pct"):
            x_ref = np.array([by_scen[ref][s][metric] for s in common_seeds], dtype=float)
            x_test = np.array([by_scen[test][s][metric] for s in common_seeds], dtype=float)
            if metric == "decode_pct":
                margins = [("pp", args.delta_decode_pp)]
            else:
                ref_mean = float(np.nanmean(x_ref))
                margins = [
                    ("abs_ms", args.delta_ms),
                    (f"rel_{args.delta_pct:g}pct", abs(ref_mean) * args.delta_pct / 100.0),
                ]
            for kind, delta in margins:
                res = paired_tost(x_ref, x_test, delta=delta, alpha=args.alpha)
                if res is not None:
                    res.update({
                        "ref": ref,
                        "test": test,
                        "metric": metric,
                        "margin_kind": kind,
                        "edge_matches": edge_matches,
                        "region_matches": reg_matches,
                        "n_common_seeds": len(common_seeds),
                    })
                    tost_rows.append(res)

    if args.baseline_pair:
        base_pairs = [tuple(p.split(":", 1)) for p in args.baseline_pair]
    else:
        base_pairs = auto_discover_baseline_pairs(scenarios)

    comp_rows = []
    for base, qcast in base_pairs:
        if base not in by_scen or qcast not in by_scen:
            continue
        common_seeds = sorted(set(by_scen[base].keys()) & set(by_scen[qcast].keys()))
        if len(common_seeds) < 2:
            continue
        edge_matches = sum(
            1
            for s in common_seeds
            if by_scen[base][s]["edge_hash"]
            and by_scen[base][s]["edge_hash"] == by_scen[qcast][s]["edge_hash"]
        )
        reg_matches = sum(
            1
            for s in common_seeds
            if by_scen[base][s]["region_hash"]
            and by_scen[base][s]["region_hash"] == by_scen[qcast][s]["region_hash"]
        )
        for metric in ("p50_ms", "p95_ms", "p99_ms", "decode_pct", "egress_mib_per_node"):
            x_b = np.array([by_scen[base][s][metric] for s in common_seeds], dtype=float)
            x_q = np.array([by_scen[qcast][s][metric] for s in common_seeds], dtype=float)
            res = paired_tost(x_b, x_q, delta=args.delta_ms if "ms" in metric else 1.0, alpha=args.alpha)
            if res is not None:
                comp_rows.append({
                    "baseline": base,
                    "qcast": qcast,
                    "metric": metric,
                    "n_pairs": res["n_pairs"],
                    "edge_matches": edge_matches,
                    "region_matches": reg_matches,
                    "mean_baseline": res["mean_ref"],
                    "mean_qcast": res["mean_test"],
                    "mean_diff_q_minus_b": res["mean_diff"],
                    "ci95_lo": res["ci95_lo"],
                    "ci95_hi": res["ci95_hi"],
                    "p_diff_t": res["p_diff_t"],
                    "p_diff_wilcox": res["p_diff_wilcox"],
                })

    def dump_csv(name, rows):
        if not rows:
            return
        with open(os.path.join(args.out_dir, name), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    def dump_json(name, obj):
        with open(os.path.join(args.out_dir, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)

    dump_csv("shadow_summary.csv", summary_rows)
    dump_json("shadow_summary.json", summary_rows)
    dump_csv("paired_tost_results.csv", tost_rows)
    dump_json("paired_tost_results.json", tost_rows)
    dump_csv("paired_comparisons.csv", comp_rows)
    dump_json("paired_comparisons.json", comp_rows)
    dump_csv("sybil_audit.csv", sybil_rows)
    write_latex_tables(
        os.path.join(args.out_dir, "shadow_tables.tex"),
        summary_rows,
        tost_rows,
        comp_rows,
        sybil_rows,
        args.alpha,
    )

    print("=== SHADOW SCENARIO SUMMARY ===")
    for r in summary_rows:
        print(
            f"{r['scenario']:24s} | n={r['n_seeds']:2d} | dec={r['decode_mean_pct']:6.2f}% "
            f"(min {r['decode_min_pct']:6.2f}%) | p50={r['p50_mean_ms']:6.1f} | "
            f"p95={r['p95_mean_ms']:6.1f} | p99={r['p99_mean_ms']:6.1f} "
            f"[{r['p99_ci95_lo']:.1f},{r['p99_ci95_hi']:.1f}] | H0={r['h0_mean_pct']:5.1f}% | "
            f"egress={r['egress_mib_mean']:.2f} MiB"
        )

    if tost_rows:
        ci_pct = int(round((1.0 - 2.0 * args.alpha) * 100))
        print("\n=== PAIRED TOST EQUIVALENCE RESULTS ===")
        for r in tost_rows:
            verdict = "EQUIV" if r["equiv_param"] else "NOT-EQUIV"
            print(
                f"{r['ref']} vs {r['test']} [{r['metric']}, {r['margin_kind']}=±{r['delta']:.2f}] "
                f"| edges={r['edge_matches']}/{r['n_common_seeds']} reg={r['region_matches']}/{r['n_common_seeds']} "
                f"| d={r['mean_diff']:+.2f} {ci_pct}%CI=[{r['ci_tost_lo']:+.2f},{r['ci_tost_hi']:+.2f}] "
                f"| p_TOST={r['p_tost']:.3e} (Wilcox={r['p_tost_wilcox']:.3e}) | {verdict}"
            )

    if comp_rows:
        print("\n=== PAIRED BASELINE COMPARISONS (Q-Cast - Baseline) ===")
        for r in comp_rows:
            print(
                f"{r['baseline']} vs {r['qcast']} [{r['metric']}] "
                f"| edges={r['edge_matches']}/{r['n_pairs']} reg={r['region_matches']}/{r['n_pairs']} "
                f"| d={r['mean_diff_q_minus_b']:+.2f} 95%CI=[{r['ci95_lo']:+.2f},{r['ci95_hi']:+.2f}] "
                f"| p_t={r['p_diff_t']:.3e} p_w={r['p_diff_wilcox']:.3e}"
            )

    if sybil_rows:
        print("\n=== SYBIL ADMISSION-GATE AUDIT ===")
        for r in sybil_rows:
            print(
                f"{r['scenario']} seed={r['seed']} | "
                f"hub0={r['hub0_verifies']}/{r['hub0_vmax']} (drop {r['hub0_dropped']}) | "
                f"hub1={r['hub1_verifies']}/{r['hub1_vmax']} (drop {r['hub1_dropped']}) | "
                f"OK={r['both_within_bound']}"
            )


if __name__ == "__main__":
    main()
