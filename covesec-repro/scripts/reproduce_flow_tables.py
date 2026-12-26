#!/usr/bin/env python3
"""Flow tier (CSE-CIC-IDS2018): re-evaluate the FROZEN libraries on the archived test samples.

Input : data/results/flows/{flows_library,flows_strict_library,flows_ablation_libraries,flows_test_sets}.json
Check : every count is compared with the archived logs (data/logs/flows/F3_test.txt, F4_ablation.txt).
Output: paper/generated/flow_table_real.tex, flow_table_bal.tex, flow_table_abl.tex, flow_numbers.json
The raw dataset is NOT needed: the test samples are archived as event records.
"""
import contextlib
import io
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import flow_induce as fi  # noqa: E402
import flows  # noqa: E402

RES = os.path.join(ROOT, "data", "results", "flows")
LOG = os.path.join(ROOT, "data", "logs", "flows")
GEN = os.path.join(ROOT, "paper", "generated")
os.makedirs(GEN, exist_ok=True)
L = lambda n: json.load(open(os.path.join(RES, n)))

lj, strict_j, abl_j, ts = L("flows_library.json"), L("flows_strict_library.json"), L("flows_ablation_libraries.json"), L("flows_test_sets.json")
sel, strict = fi.library_from_json(lj["induced"]), fi.library_from_json(strict_j)
systems = {"hand_rules": (lj["hand_params"], None, None),
           "induced_selected": (sel.params, sel.rules, sel.extract),
           "induced_strict": (strict.params, strict.rules, strict.extract)}
ablations = {}
for name, j in abl_j.items():
    lib = fi.library_from_json(j)
    ablations[name] = (lib.params, lib.rules, lib.extract)
sets = {"balanced": ts["test_balanced"], "realistic": ts["test_realistic"]}
assert len(sets["balanced"]) == 1100 and len(sets["realistic"]) == 2000


def counts(events, spec):
    with contextlib.redirect_stdout(io.StringIO()):
        return fi.flow_report(events, "x", *spec)


C = {(s, t): counts(ev, spec) for s, spec in systems.items() for t, ev in sets.items()}
CA = {(a, "realistic"): counts(sets["realistic"], spec) for a, spec in ablations.items()}
CA[("all_features", "realistic")] = C[("induced_selected", "realistic")]

# ------------------------------------------------ cross-check against the archived logs
KEYS = {"attacks (truth BLOCK) let through as ALLOW": "blk_pass", "attacks blocked (with proof)": "blk_blocked",
        "attacks escalated as ALERT (abstain)": "blk_alert", "infiltration (truth ALERT) let through as ALLOW": "alr_pass",
        "benign allowed": "ben_allowed", "benign falsely BLOCKED": "ben_blocked",
        "decisions carrying a proof (coverage)": "certified"}


def parse_log(path):
    out, cur = {}, None
    for line in open(path):
        m = re.match(r"\s+--- (\S+(?: / [A-Z ]+ test)?) \(n=(\d+)\) ---", line)
        if m:
            cur = (m.group(1), int(m.group(2)))
            out[cur] = {}
            continue
        m = re.match(r"\s{4}(.+?)\s{2,}(\d+)/(\d+)\s", line)
        if m and cur and m.group(1) in KEYS:
            out[cur][KEYS[m.group(1)]] = (int(m.group(2)), int(m.group(3)))
    return out


checked = 0
f3 = parse_log(os.path.join(LOG, "F3_test.txt"))
for (name, n), vals in f3.items():
    t = "balanced" if n == 1100 else "realistic"
    for k, (num, den) in vals.items():
        den_key = {"blk_pass": "blk_n", "blk_blocked": "blk_n", "blk_alert": "blk_n", "alr_pass": "alr_n",
                   "ben_allowed": "ben_n", "ben_blocked": "ben_n", "certified": "n"}[k]
        assert C[(name, t)][k] == num and C[(name, t)][den_key] == den, (name, t, k, C[(name, t)][k], num)
        checked += 1
f4 = parse_log(os.path.join(LOG, "F4_ablation.txt"))
for (name, n), vals in f4.items():
    a = name.split(" / ")[0]
    if "REALISTIC" not in name or a not in ablations:
        continue
    for k, (num, den) in vals.items():
        assert CA[(a, "realistic")][k] == num, (a, k)
        checked += 1
print(f"OK: {checked} counts re-computed from the archived libraries and test samples match the archived logs exactly.")

# ------------------------------------------------ tables
def cell(k, n):
    lo, hi = fi.wilson_ci(k, n)
    return f"{100 * k / n:.1f} [{100 * lo:.1f}, {100 * hi:.1f}]"


def table(t, caption, label):
    cols = ["hand_rules", "induced_selected", "induced_strict"]
    g = lambda s, k: C[(s, t)][k]
    n = C[("hand_rules", t)]["n"]
    rows = [("Attacks let through (\\textsc{Allow})", "blk_pass", "blk_n"), ("Attacks blocked with proof", "blk_blocked", "blk_n"),
            ("Attacks escalated (no proof)", "blk_alert", "blk_n"), ("Infiltration let through", "alr_pass", "alr_n"),
            ("Benign allowed", "ben_allowed", "ben_n"), ("Benign falsely blocked", "ben_blocked", "ben_n"),
            ("Benign escalated", None, "ben_n"), ("Decisions with a proof", "certified", "n")]
    body = []
    for label_, k, d in rows:
        cells = []
        for s in cols:
            kk = g(s, k) if k else g(s, "ben_n") - g(s, "ben_allowed") - g(s, "ben_blocked")
            cells.append(cell(kk, g(s, d)))
        body.append(f"{label_} & " + " & ".join(cells) + "\\\\")
    nn = {k: C[("hand_rules", t)][k] for k in ("blk_n", "alr_n", "ben_n")}
    return ("\\begin{table}[t]\\centering\\small\n\\caption{" + caption.format(n=n, **nn) + " Percent [Wilson 95\\% CI].}\n"
            f"\\label{{{label}}}\n\\begin{{tabular}}{{lccc}}\n\\toprule\n & Hand-written & Induced (selected) & Induced (strict)\\\\\n\\midrule\n"
            + "\n".join(body) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")


open(os.path.join(GEN, "flow_table_real.tex"), "w").write(table(
    "realistic", "Realistic-prevalence test sample ($n={n}$: {blk_n} attack, {alr_n} infiltration, {ben_n} benign flows).", "tab:flow-real"))
open(os.path.join(GEN, "flow_table_bal.tex"), "w").write(table(
    "balanced", "Balanced test sample ($n={n}$: {blk_n} attack, {alr_n} infiltration, {ben_n} benign flows).", "tab:flow-bal"))
names = [("all_features", "All 22 features"), ("no_tcp_window", "No TCP window"),
         ("no_window_no_flags", "No window, no flags"), ("volume_and_ports_only", "Volume and ports only")]
rows = []
for a, label in names:
    c = CA[(a, "realistic")]
    rows.append(f"{label} & {cell(c['blk_blocked'], c['blk_n'])} & {cell(c['blk_pass'], c['blk_n'])} & "
                f"{100 * c['ben_allowed'] / c['ben_n']:.1f} & {cell(c['ben_blocked'], c['ben_n'])} & "
                f"{100 * c['alr_pass'] / c['alr_n']:.1f} & {100 * c['certified'] / c['n']:.1f}\\\\")
open(os.path.join(GEN, "flow_table_abl.tex"), "w").write(
    "\\begin{table}[t]\\centering\\small\n\\caption{Feature ablations on the realistic-prevalence test sample. Percent; Wilson 95\\% CI where shown.}\n"
    "\\label{tab:flow-abl}\n\\resizebox{\\textwidth}{!}{%\n\\begin{tabular}{lcccccc}\n\\toprule\nFeature set & Attacks blocked & Attacks let through & Benign allowed & "
    "Benign blocked & Infiltration let through & With proof\\\\\n\\midrule\n" + "\n".join(rows) + "\n\\bottomrule\n\\end{tabular}}\n\\end{table}\n")
json.dump({"systems": {f"{s}/{t}": v for (s, t), v in C.items()},
           "ablations": {a: v for (a, _), v in CA.items()}}, open(os.path.join(GEN, "flow_numbers.json"), "w"), indent=1)
print("wrote flow_table_real.tex, flow_table_bal.tex, flow_table_abl.tex, flow_numbers.json")
