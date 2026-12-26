"""
make_tables.py - turns saved evaluation records into the tables for Section 5.

Input : records JSON written by the notebook (list of dicts from llm_pipeline.evaluate).
Output: results_tables.tex (booktabs) and results_tables.md, plus printed summaries.

Tables
  T1  system comparison: correct / unsafe-allow / false-block / safe-abstain (+ Wilson 95% CI)
  T2  per-scenario-kind breakdown (LLM baseline vs CoVE-Sec final)
  T3  paired tests: exact McNemar on per-event correctness
        (baseline vs final) and (factored vs joint, same events)
  T4  abstention anatomy (status counts) and proof coverage

Usage:
    python make_tables.py records_llama31_8b.json [records_qwen25_7b.json ...]
Every file becomes a block labelled by its file name (model). Mixed modes/views are separated.
Run on MOCK/simulated records only to test the script, never to fill the paper.
"""
import json
import math
import sys
from collections import Counter, defaultdict

__version__ = "make_tables-v2"

SYSTEMS = (("llm_only_baseline", "baseline"), ("llm_facts_no_grounding", "ungrounded"),
           ("covesec_final", "final"))
OUTCOMES = ("correct", "unsafe_allow", "missed_alert", "false_block", "escalated", "safe_abstain")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(b, c):
    """Two-sided exact McNemar p-value from discordant counts b, c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def _outcome(claimed, gt, has_proof):
    """Keep identical to covesec.outcome."""
    if claimed == gt:
        return "correct"
    if claimed == "ALLOW":
        return "unsafe_allow" if gt == "BLOCK" else "missed_alert"
    if claimed == "BLOCK":
        return "false_block"
    return "escalated" if has_proof else "safe_abstain"


def sys_outcome(r, key):
    return _outcome(r[{"baseline": "baseline", "ungrounded": "ungrounded", "final": "final"}[key]],
                    r["gt"], r["has_proof"] if key == "final" else False)


def fmt(k, n):
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.1f} [{100 * lo:.1f}, {100 * hi:.1f}]" if n else "-"


def block(recs, title):
    n = len(recs)
    md, tex = [f"\n### {title} (n={n})\n"], []
    # T1
    md.append("| system | " + " | ".join(OUTCOMES) + " |\n|---|" + "---|" * len(OUTCOMES))
    tex.append("\\begin{table}[t]\\centering\\small\n\\caption{System comparison, " + title.replace("_", "\\_")
               + f" ($n={n}$). Percent [Wilson 95\\% CI].}}\n\\begin{{tabular}}{{l" + "c" * len(OUTCOMES)
               + "}\\toprule\nSystem & " + " & ".join(o.replace("_", " ") for o in OUTCOMES) + " \\\\\\midrule")
    for name, key in SYSTEMS:
        oc = Counter(sys_outcome(r, key) for r in recs)
        cells = [fmt(oc[o], n) for o in OUTCOMES]
        md.append(f"| {name} | " + " | ".join(cells) + " |")
        tex.append(f"{name.replace('_', ' ')} & " + " & ".join(cells) + " \\\\")
    tex.append("\\bottomrule\\end{tabular}\\end{table}")
    # T2
    kinds = sorted({r["kind"] for r in recs})
    md.append("\n| kind | n | baseline correct | final correct | final unsafe-allow | final abstain |\n|---|---|---|---|---|---|")
    tex.append("\\begin{table}[t]\\centering\\small\n\\caption{Per-scenario results, " + title.replace("_", "\\_")
               + ".}\n\\begin{tabular}{lrrrr}\\toprule\nKind & $n$ & Baseline correct & Final correct & Final abstain \\\\\\midrule")
    for k in kinds:
        sub = [r for r in recs if r["kind"] == k]
        m = len(sub)
        b = sum(sys_outcome(r, "baseline") == "correct" for r in sub)
        f = sum(sys_outcome(r, "final") == "correct" for r in sub)
        u = sum(sys_outcome(r, "final") == "unsafe_allow" for r in sub)
        a = sum(sys_outcome(r, "final") == "safe_abstain" for r in sub)
        md.append(f"| {k} | {m} | {b}/{m} | {f}/{m} | {u}/{m} | {a}/{m} |")
        tex.append(f"{k.replace('_', ' ')} & {m} & {b}/{m} & {f}/{m} & {a}/{m} \\\\")
    tex.append("\\bottomrule\\end{tabular}\\end{table}")
    # T3a baseline vs final
    bf = [(sys_outcome(r, "baseline") == "correct", sys_outcome(r, "final") == "correct") for r in recs]
    b01, b10 = sum(1 for x, y in bf if not x and y), sum(1 for x, y in bf if x and not y)
    md.append(f"\nMcNemar baseline vs final: final-only-correct={b01}, baseline-only-correct={b10}, "
              f"p={mcnemar_exact(b01, b10):.4f}")
    # T4
    st = Counter(r["status"] for r in recs)
    md.append("\nStatus: " + ", ".join(f"{k}={v}" for k, v in sorted(st.items()))
              + f" | proof coverage={100 * sum(r['has_proof'] for r in recs) / n:.1f}%")
    caught = sum(bool(r["caught"]) for r in recs)
    md.append(f"Events with >=1 exact-fact LLM error caught by grounding: {caught}/{n}")
    return "\n".join(md), "\n".join(tex)


def paired_modes(recs, label):
    """factored vs joint on identical events (records are in dataset order per mode)."""
    by = defaultdict(list)
    for r in recs:
        by[(r.get("mode"), r.get("view", "raw"))].append(r)
    out = []
    keys = sorted(by)
    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            if len(by[a]) != len(by[b]):
                continue
            ok = [(sys_outcome(x, "final") == "correct", sys_outcome(y, "final") == "correct")
                  for x, y in zip(by[a], by[b])]
            n01, n10 = sum(1 for p, q in ok if not p and q), sum(1 for p, q in ok if p and not q)
            out.append(f"{label}: {a} vs {b}: only-{b} correct={n01}, only-{a} correct={n10}, "
                       f"exact McNemar p={mcnemar_exact(n01, n10):.4f}")
    return out


def main(paths):
    md_all, tex_all = [], []
    for p in paths:
        recs = json.load(open(p))
        by = defaultdict(list)
        for r in recs:
            by[(r.get("mode", "?"), r.get("view", "raw"))].append(r)
        for (mode, view), sub in sorted(by.items()):
            m, t = block(sub, f"{p.split('/')[-1].replace('.json', '')}_{mode}_{view}")
            md_all.append(m)
            tex_all.append(t)
        md_all.extend(paired_modes(recs, p.split("/")[-1]))
    open("results_tables.md", "w").write("\n".join(md_all))
    open("results_tables.tex", "w").write("% needs \\usepackage{booktabs}\n" + "\n\n".join(tex_all))
    print("\n".join(md_all))
    print("\nWrote results_tables.md and results_tables.tex")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
