#!/usr/bin/env python3
"""Check that the numbers quoted in the paper text equal the values recomputed from the archived data.
Run after the three reproduce_* scripts (make reproduce does this). Exits non-zero on any mismatch."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
G = os.path.join(ROOT, "paper", "generated")
N = json.load(open(os.path.join(G, "llm_numbers.json")))
F = json.load(open(os.path.join(G, "flow_numbers.json")))
fails, n = [], 0


def eq(name, got, want, tol=0.0):
    global n
    n += 1
    ok = abs(got - want) <= tol if isinstance(want, float) else got == want
    if not ok:
        fails.append(f"{name}: paper says {want}, data gives {got}")


c = lambda key, field: N[key][field]
# ---- deterministic system and the three LLM systems (Table: primary frozen test; Abstract/Intro/Results)
eq("det correct", c("det_only", "correct"), 237); eq("det unsafe", c("det_only", "unsafe"), 7); eq("det false block", c("det_only", "fblock"), 6)
exp = {"qwen25_7b": {"baseline": (184, 37, 17, 12), "ungrounded": (204, 25, 2, 19), "final": (219, 0, 0, 31)},
       "llama31_8b": {"baseline": (173, 53, 24, 0), "ungrounded": (241, 9, 0, 0), "final": (228, 0, 0, 22)}}
for t, d in exp.items():
    for s, (cor, uns, fb, ab) in d.items():
        for f, v in zip(("correct", "unsafe", "fblock", "abst"), (cor, uns, fb, ab)):
            eq(f"{t}/{s}/{f}", c(f"{t}/{s}", f), v)
# percentages quoted in the abstract
eq("qwen baseline unsafe+fblock %", round(100 * (37 + 17) / 250, 1), 21.6); eq("llama baseline unsafe+fblock %", round(100 * (53 + 24) / 250, 1), 30.8)
eq("qwen ungrounded unsafe %", round(100 * 25 / 250, 1), 10.0); eq("llama ungrounded unsafe %", round(100 * 9 / 250, 1), 3.6)
eq("qwen abstain %", round(100 * 31 / 250, 1), 12.4); eq("llama abstain %", round(100 * 22 / 250, 1), 8.8)
# paired tests
eq("qwen mcnemar baseline/final", tuple(N["qwen25_7b/mcnemar_baseline_vs_final"].values()), (51, 16))
eq("llama mcnemar baseline/final", tuple(N["llama31_8b/mcnemar_baseline_vs_final"].values()), (69, 14))
eq("qwen ungrounded-only unsafe", c("qwen25_7b/unsafe_ungrounded_vs_final", "ungrounded_only"), 25)
eq("llama ungrounded-only unsafe", c("llama31_8b/unsafe_ungrounded_vs_final", "ungrounded_only"), 9)
eq("llama p unsafe", round(c("llama31_8b/unsafe_ungrounded_vs_final", "p"), 3), 0.004, 0.0005)
for t in ("qwen25_7b", "llama31_8b"):
    eq(f"{t} det-wrong vs final", (c(f"{t}/det_wrong_vs_final", "det_only_wrong"), c(f"{t}/det_wrong_vs_final", "final_only_wrong")), (13, 0))
    eq(f"{t} det p", round(c(f"{t}/det_wrong_vs_final", "p"), 4), 0.0002, 0.00005)
# what grounding catches (Qwen)
eq("qwen events with exact-fact error", N["qwen25_7b/events_with_exact_fact_error"], 40)
eq("qwen is_admin errors", N["qwen25_7b/exact_fact_event_errors"]["is_admin"], 27)
eq("qwen allowlisted errors", N["qwen25_7b/exact_fact_event_errors"]["allowlisted"], 14)
eq("qwen ungrounded wrong with fact error", N["qwen25_7b/ungrounded_wrong_with_fact_error"], 28)
# ablations
eq("llama exact-fact err % factored", round(N["llama31_8b/factored_raw/exact_fact_error_pct"], 1), 0.8)
eq("llama exact-fact err % joint", round(N["llama31_8b/joint_raw/exact_fact_error_pct"], 1), 17.4)
eq("qwen exact-fact err % factored", round(N["qwen25_7b/factored_raw/exact_fact_error_pct"], 1), 3.3)
eq("qwen exact-fact err % joint", round(N["qwen25_7b/joint_raw/exact_fact_error_pct"], 1), 6.2)
eq("llama techniques_seen wrong events (joint)", N["llama31_8b/joint_raw/exact_fact_event_errors"]["techniques_seen"], 104)
eq("llama joint ungrounded unsafe", N["llama31_8b/joint_raw/ungrounded"]["unsafe"], 23)
eq("llama joint ungrounded false block", N["llama31_8b/joint_raw/ungrounded"]["fblock"], 30)
eq("llama joint final abstain", N["llama31_8b/joint_raw/final"]["abst"], 86)
eq("llama factored-vs-joint discordant", tuple(list(N["llama31_8b/final_correct_factored_vs_joint_raw"].values())[:2]), (64, 0))
eq("qwen final correct factored/joint", (N["qwen25_7b/factored_raw/final"]["correct"], N["qwen25_7b/joint_raw/final"]["correct"]), (219, 223))
eq("qwen factored-vs-joint p", round(N["qwen25_7b/final_correct_factored_vs_joint_raw"]["p"], 2), 0.39, 0.005)
eq("llama final correct factored/rawnorm", (N["llama31_8b/factored_raw/final"]["correct"], N["llama31_8b/factored_raw+norm/final"]["correct"]), (228, 225))
eq("llama rawnorm p", round(N["llama31_8b/final_correct_factored_vs_factored_raw+norm"]["p"], 2), 0.45, 0.005)
eq("qwen rawnorm final unsafe", N["qwen25_7b/factored_raw+norm/final"]["unsafe"], 6)
# ---- flow tier
fs = F["systems"]
g = lambda s, t, k: fs[f"{s}/{t}"][k]
for (s, t, k), v in {("induced_selected", "realistic", "blk_pass"): 1, ("induced_selected", "realistic", "blk_n"): 724,
                     ("induced_selected", "realistic", "blk_blocked"): 571, ("induced_selected", "realistic", "alr_pass"): 16,
                     ("induced_selected", "realistic", "alr_n"): 33, ("induced_selected", "realistic", "ben_allowed"): 850,
                     ("induced_selected", "realistic", "ben_n"): 1243, ("induced_selected", "realistic", "ben_blocked"): 6,
                     ("induced_selected", "realistic", "certified"): 1444, ("hand_rules", "realistic", "blk_pass"): 35,
                     ("hand_rules", "realistic", "blk_blocked"): 190, ("hand_rules", "realistic", "ben_allowed"): 301,
                     ("hand_rules", "realistic", "certified"): 688, ("induced_strict", "realistic", "blk_pass"): 0,
                     ("induced_strict", "realistic", "ben_allowed"): 0, ("induced_strict", "realistic", "certified"): 577,
                     ("induced_selected", "balanced", "blk_pass"): 0, ("induced_selected", "balanced", "blk_n"): 900,
                     ("induced_selected", "balanced", "blk_blocked"): 609, ("induced_selected", "balanced", "alr_pass"): 43,
                     ("induced_selected", "balanced", "ben_allowed"): 64, ("hand_rules", "balanced", "blk_pass"): 18}.items():
    eq(f"flows {s}/{t}/{k}", g(s, t, k), v)
fa = F["ablations"]
for (a, k), v in {("no_tcp_window", "blk_blocked"): 444, ("no_tcp_window", "ben_blocked"): 27, ("no_window_no_flags", "blk_blocked"): 550,
                  ("no_window_no_flags", "ben_blocked"): 27, ("volume_and_ports_only", "blk_blocked"): 251,
                  ("volume_and_ports_only", "alr_pass"): 1, ("volume_and_ports_only", "ben_allowed"): 450}.items():
    eq(f"flow ablation {a}/{k}", fa[a][k], v)
# ---- deterministic tier text (51.5/28.0 vs 86.0/6.8)
log = open(os.path.join(ROOT, "data", "logs", "llm", "P0_selftest_v5.txt")).read()
hard = log[log.index("Tier: hard"):]
v1 = re.search(r"naive extractor v1\s+correct=([\d.]+)\s+unsafe_allow=([\d.]+)", hard)
v2 = re.search(r"normalising extractor v2\s+correct=([\d.]+)\s+unsafe_allow=([\d.]+)", hard)
eq("naive correct %", round(100 * float(v1.group(1)), 1), 51.5); eq("naive unsafe allow %", round(100 * float(v1.group(2)), 1), 28.0)
eq("normalising correct %", round(100 * float(v2.group(1)), 1), 86.0); eq("normalising unsafe allow %", round(100 * float(v2.group(2)), 1), 6.8)
print(f"checked {n} quoted numbers")
if fails:
    print("MISMATCHES:\n  " + "\n  ".join(fails))
    sys.exit(1)
print("OK: every checked number in the paper text matches the data recomputed from the archive.")
