#!/usr/bin/env python3
"""Deterministic tiers and verifier fault injection.

Re-runs covesec.run(n=600) (Python reference backend unless z3 is installed), parses the archived Z3 log
(data/logs/llm/P0_selftest_v5.txt) and checks that both give the same numbers. Writes
paper/generated/det_table_extractors.tex and det_table_faults.tex from the archived (Z3) log.
"""
import contextlib
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import covesec  # noqa: E402

GEN = os.path.join(ROOT, "paper", "generated")
os.makedirs(GEN, exist_ok=True)


def parse(text):
    tiers, faults, tier = {}, {}, None
    for line in text.splitlines():
        m = re.match(r"=== Tier: (\w+) \(n=(\d+)\) ===", line)
        if m:
            tier = m.group(1)
            tiers[tier] = {}
            continue
        m = re.match(r"\s+(naive extractor v1|normalising extractor v2)\s+(.*)", line)
        if m and tier:
            tiers[tier][m.group(1)] = {k: float(v) for k, v in re.findall(r"(\w+)=([\d.]+)", m.group(2))}
            continue
        m = re.match(r"\s+(fact_flip|wrong_conclusion|wrong_rule|threshold_tamper)\s+(\d+)\s+([\d.]+)\s+([\d.]+)", line)
        if m:
            faults[m.group(1)] = (int(m.group(2)), float(m.group(3)), float(m.group(4)))
    return tiers, faults


archived = parse(open(os.path.join(ROOT, "data", "logs", "llm", "P0_selftest_v5.txt")).read())
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    covesec.run(n=600)
rerun = parse(buf.getvalue())
backend = "Z3" if covesec.HAVE_Z3 else "python reference"
assert archived == rerun, f"re-run ({backend}) differs from the archived Z3 log"
print(f"OK: re-run with the {backend} backend reproduces the archived Z3 numbers exactly.")

tiers, faults = archived
hard = tiers["hard"]
rows = []
for k, label in (("naive extractor v1", "Naive extractor (raw regex, prefix match)"),
                 ("normalising extractor v2", "Normalising extractor (final)")):
    v = hard[k]
    rows.append(f"{label} & {100 * v['correct']:.1f} & {100 * v['unsafe_allow']:.1f} & "
                f"{100 * v['missed_alert']:.1f} & {100 * v['false_block']:.1f}\\\\")
open(os.path.join(GEN, "det_table_extractors.tex"), "w").write(
    "\\begin{table}[t]\\centering\\small\n\\caption{Deterministic rule engine on the 600 adversarial scenarios (percent of events). "
    "The normalising extractor decodes percent-encoding, turns comments into spaces and unwraps versioned comments.}\n"
    "\\label{tab:det-ext}\n\\begin{tabular}{lcccc}\n\\toprule\nExtractor & Correct & Unsafe allow & Missed alert & False block\\\\\n\\midrule\n"
    + "\n".join(rows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")
names = {"fact_flip": "Hallucinated fact (consistent derivation)", "wrong_conclusion": "Wrong claimed action",
         "wrong_rule": "Wrong cited rule", "threshold_tamper": "Weakened rule threshold"}
frows = [f"{names[k]} & {faults[k][0]} & {100 * faults[k][1]:.0f} & {100 * faults[k][2]:.0f}\\\\" for k in names]
open(os.path.join(GEN, "det_table_faults.tex"), "w").write(
    "\\begin{table}[t]\\centering\\small\n\\caption{Fault injection with the real Z3 backend: percent of faulty proof packages rejected "
    "by the derivation stage alone and by all three stages.}\n\\label{tab:faults}\n\\begin{tabular}{lrcc}\n\\toprule\n"
    "Fault & $n$ & Derivation only & All stages\\\\\n\\midrule\n" + "\n".join(frows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")
print("wrote det_table_extractors.tex and det_table_faults.tex")
