#!/usr/bin/env python3
"""Recompute every LLM-tier number and table of the paper from the archived per-event records.

Input : data/results/llm/test_<model>_v3_all.json   (250 events x 3 configurations per model)
Output: paper/generated/llm_table_main.tex, llm_table_kind.tex, llm_table_abl.tex, llm_numbers.json
No model, GPU or network is needed: the records contain every model answer and the deterministic facts.
"""
import collections
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import covesec  # noqa: E402

RES = os.path.join(ROOT, "data", "results", "llm")
GEN = os.path.join(ROOT, "paper", "generated")
os.makedirs(GEN, exist_ok=True)
MODELS = (("qwen25_7b", "Qwen2.5-7B-Instruct"), ("llama31_8b", "Llama-3.1-8B-Instruct"))
CFG = (("factored", "raw", "Factored, raw view (primary)"),
       ("factored", "raw+norm", "Factored, normalised view added"),
       ("joint", "raw", "Joint (baseline decision in prompt)"))
EXACT = ("rate", "is_admin", "allowlisted", "techniques_seen", "chain_ordered")
out = covesec.outcome


def wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def pct(k, n):
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.1f} [{100 * lo:.1f}, {100 * hi:.1f}]"


def mcnemar(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def cats(rows, getter):
    c = collections.Counter(out(*getter(r)) for r in rows)
    return dict(n=len(rows), correct=c["correct"], unsafe=c["unsafe_allow"] + c["missed_alert"],
                unsafe_allow=c["unsafe_allow"], missed_alert=c["missed_alert"],
                fblock=c["false_block"], abst=c["escalated"] + c["safe_abstain"])


base_g = lambda r: (r["baseline"], r["gt"], False)
ung_g = lambda r: (r["ungrounded"], r["gt"], False)
fin_g = lambda r: (r["final"], r["gt"], r["has_proof"])
det_g = lambda r: (covesec.decide(r["det"])[0], r["gt"], covesec.decide(r["det"])[1] is not None)

data = {}
for tag, _ in MODELS:
    allr = json.load(open(os.path.join(RES, f"test_{tag}_v3_all.json")))
    data[tag] = {(c[0], c[1]): [r for r in allr if (r["mode"], r["view"]) == (c[0], c[1])] for c in CFG}
    assert all(len(v) == 250 for v in data[tag].values())
ref = [(r["kind"], r["gt"]) for r in data["qwen25_7b"][("factored", "raw")]]
for tag, _ in MODELS:                                   # identical events in identical order, everywhere
    for c in CFG:
        assert [(r["kind"], r["gt"]) for r in data[tag][(c[0], c[1])]] == ref

N = {}                                                  # numbers quoted in the paper text
prim = {t: data[t][("factored", "raw")] for t, _ in MODELS}
det = cats(prim["qwen25_7b"], det_g)
N["det_only"] = det
for t, _ in MODELS:
    N[f"{t}/baseline"] = cats(prim[t], base_g)
    N[f"{t}/ungrounded"] = cats(prim[t], ung_g)
    N[f"{t}/final"] = cats(prim[t], fin_g)
    rr = prim[t]
    N[f"{t}/mcnemar_baseline_vs_final"] = {
        "final_only_correct": sum(1 for r in rr if r["final"] == r["gt"] and r["baseline"] != r["gt"]),
        "baseline_only_correct": sum(1 for r in rr if r["baseline"] == r["gt"] and r["final"] != r["gt"])}
    bad = ("unsafe_allow", "missed_alert")
    u = sum(1 for r in rr if out(*ung_g(r)) in bad and out(*fin_g(r)) not in bad)
    f = sum(1 for r in rr if out(*fin_g(r)) in bad and out(*ung_g(r)) not in bad)
    N[f"{t}/unsafe_ungrounded_vs_final"] = {"ungrounded_only": u, "final_only": f, "p": mcnemar(u, f)}
    wrong = ("unsafe_allow", "missed_alert", "false_block")
    a = sum(1 for r in rr if out(*det_g(r)) in wrong and out(*fin_g(r)) not in wrong)
    b = sum(1 for r in rr if out(*fin_g(r)) in wrong and out(*det_g(r)) not in wrong)
    N[f"{t}/det_wrong_vs_final"] = {"det_only_wrong": a, "final_only_wrong": b, "p": mcnemar(a, b)}
    N[f"{t}/exact_fact_event_errors"] = {k: sum(r["llm_facts"][k] != r["det"][k] for r in rr) for k in EXACT}
    N[f"{t}/events_with_exact_fact_error"] = sum(1 for r in rr if any(r["llm_facts"][k] != r["det"][k] for k in EXACT))
    N[f"{t}/ungrounded_wrong_with_fact_error"] = sum(
        1 for r in rr if any(r["llm_facts"][k] != r["det"][k] for k in EXACT) and r["ungrounded"] != r["gt"])
    for c in CFG[1:]:
        A, B = prim[t], data[t][(c[0], c[1])]
        a = sum(1 for x, y in zip(A, B) if x["final"] == x["gt"] and y["final"] != y["gt"])
        b = sum(1 for x, y in zip(A, B) if y["final"] == y["gt"] and x["final"] != x["gt"])
        N[f"{t}/final_correct_factored_vs_{c[0]}_{c[1]}"] = {"factored_raw_only": a, "other_only": b, "p": mcnemar(a, b)}
    for c in CFG:
        rr2 = data[t][(c[0], c[1])]
        N[f"{t}/{c[0]}_{c[1]}/final"] = cats(rr2, fin_g)
        N[f"{t}/{c[0]}_{c[1]}/ungrounded"] = cats(rr2, ung_g)
        N[f"{t}/{c[0]}_{c[1]}/exact_fact_event_errors"] = {k: sum(r["llm_facts"][k] != r["det"][k] for r in rr2) for k in EXACT}
        N[f"{t}/{c[0]}_{c[1]}/exact_fact_error_pct"] = 100 * sum(
            sum(r["llm_facts"][k] != r["det"][k] for r in rr2) for k in EXACT) / 1250

# ---------------------------------------------------------------- table: main
def rowA(label, c):
    n = c["n"]
    return f"{label} & {pct(c['correct'], n)} & {pct(c['unsafe'], n)} & {pct(c['fblock'], n)} & {pct(c['abst'], n)}\\\\"


lines = ["\\multicolumn{5}{l}{\\emph{Deterministic only (no LLM)}}\\\\", rowA("Rules + deterministic extractor", det)]
for t, name in MODELS:
    lines += ["\\midrule", f"\\multicolumn{{5}}{{l}}{{\\emph{{{name}}}}}\\\\",
              rowA("LLM decides (policy in prompt)", N[f"{t}/baseline"]),
              rowA("LLM facts + rules, no grounding", N[f"{t}/ungrounded"]),
              rowA("CoVE-Sec (grounded, certified)", N[f"{t}/final"])]
main_tex = ("\\begin{table}[t]\\centering\\small\n\\caption{Primary frozen test ($n=250$ events). Percent [Wilson 95\\% CI]. "
            "Unsafe = an attack, or an event that required an alert, was allowed; abstention = \\textsc{Alert} where the "
            "truth differs.}\n\\label{tab:llm-main}\n\\resizebox{\\textwidth}{!}{%\n\\begin{tabular}{lcccc}\n\\toprule\n"
            "System & Correct & Unsafe & False block & Abstention\\\\\n\\midrule\n" + "\n".join(lines) +
            "\n\\bottomrule\n\\end{tabular}}\n\\end{table}\n")
open(os.path.join(GEN, "llm_table_main.tex"), "w").write(main_tex)

# ---------------------------------------------------------------- table: per kind
KINDS = ["inj_sqli", "inj_admin", "inj_extract", "inj_extract_obf", "xff_spoof", "sqli_novel",
         "benign_union", "ambiguous", "partial_chain", "admin_lookalike"]
rows = []
for k in KINDS:
    sub0 = [r for r in prim["qwen25_7b"] if r["kind"] == k]
    d = cats(sub0, det_g)
    row = [k.replace("_", "\\_"), str(len(sub0)), str(d["unsafe"] + d["fblock"])]
    for t, _ in MODELS:
        sub = [r for r in prim[t] if r["kind"] == k]
        b, u, f = cats(sub, base_g), cats(sub, ung_g), cats(sub, fin_g)
        row += [str(b["correct"]), str(u["unsafe"] + u["fblock"]), f"{f['correct']}/{f['abst']}"]
    rows.append(" & ".join(row) + " \\\\")
kind_tex = ("\\begin{table}[t]\\centering\\small\n\\caption{Selected scenario kinds, per model (primary configuration). "
            "Det.\\ = wrong decisions of the deterministic system; LLM = correct decisions of the directly deciding LLM; "
            "Ungr.\\ = wrong or unsafe decisions of the ungrounded facts-plus-rules system; CoVE = correct/abstained "
            "decisions of CoVE-Sec.}\n\\label{tab:llm-kind}\n\\begin{tabular}{lrr|ccc|ccc}\n\\toprule\n"
            " & & & \\multicolumn{3}{c|}{Qwen2.5-7B} & \\multicolumn{3}{c}{Llama-3.1-8B}\\\\\n"
            "Kind & $n$ & Det. & LLM & Ungr. & CoVE & LLM & Ungr. & CoVE\\\\\n\\midrule\n" + "\n".join(rows) +
            "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")
open(os.path.join(GEN, "llm_table_kind.tex"), "w").write(kind_tex)

# ---------------------------------------------------------------- table: ablations
abl = []
for t, name in MODELS:
    abl += ["\\midrule", f"\\multicolumn{{6}}{{l}}{{\\emph{{{name}}}}}\\\\"]
    for mode, view, label in CFG:
        f, u = N[f"{t}/{mode}_{view}/final"], N[f"{t}/{mode}_{view}/ungrounded"]
        e = N[f"{t}/{mode}_{view}/exact_fact_error_pct"]
        abl.append(f"{label} & {pct(f['correct'], 250)} & {f['unsafe']} & {f['abst']} & {u['unsafe'] + u['fblock']} & {e:.1f}\\\\")
abl_tex = ("\\begin{table}[t]\\centering\\small\n\\caption{Ablations on the 250 test events. Final = CoVE-Sec; unsafe and "
           "abstention are event counts; Ungr.\\ = unsafe plus false-block decisions of the ungrounded system; "
           "Fact err.\\ = wrong exact-fact answers (percent of 1250).}\n\\label{tab:llm-abl}\n"
           "\\resizebox{\\textwidth}{!}{%\n\\begin{tabular}{lccccc}\n\\toprule\nConfiguration & Final correct & Final unsafe & Final abstain & "
           "Ungr.\\ wrong & Fact err.\\\\\n" + "\n".join(abl) + "\n\\bottomrule\n\\end{tabular}}\n\\end{table}\n")
open(os.path.join(GEN, "llm_table_abl.tex"), "w").write(abl_tex)
json.dump(N, open(os.path.join(GEN, "llm_numbers.json"), "w"), indent=1, default=float)
print("wrote llm_table_main.tex, llm_table_kind.tex, llm_table_abl.tex, llm_numbers.json")
for t, _ in MODELS:
    for s in ("baseline", "ungrounded", "final"):
        c = N[f"{t}/{s}"]
        print(f"  {t:<11}{s:<11} correct={c['correct']:>3} unsafe={c['unsafe']:>3} false_block={c['fblock']:>3} abstain={c['abst']:>3}")
print("  deterministic-only:", {k: det[k] for k in ("correct", "unsafe", "fblock", "abst")})
