#!/usr/bin/env python3
"""Generate the appendix material directly from the code and archived libraries so that it cannot drift:
prompts (llm_pipeline.py), scenario kinds (covesec.py) and the induced flow rules (data/results/flows)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import covesec  # noqa: E402
import llm_pipeline as lp  # noqa: E402

GEN = os.path.join(ROOT, "paper", "generated")
os.makedirs(GEN, exist_ok=True)


def esc(s):
    return (s.replace("\\", "\\textbackslash{}").replace("_", "\\_").replace("&", "\\&").replace("%", "\\%")
             .replace("#", "\\#").replace("$", "\\$").replace("{", "\\{").replace("}", "\\}"))


# ------------------------------------------------------------ prompts
def block(title, text):
    assert "\\end{lstlisting}" not in text
    return f"\\paragraph{{{title}}}\n\\begin{{lstlisting}}\n{text}\n\\end{{lstlisting}}\n"


p = []
p.append(block("System prompt of every fact question (chat format)", lp.SYSTEM_FACT))
qs = "\n\n".join(f"[{k}]  {v}" for k, v in lp.Q_V3.items())
p.append(block("Question appended to the system prompt, per fact", qs))
shots = []
for k, lst in lp.SHOTS_V3.items():
    shots.append(f"[{k}]")
    shots += [f"  <data>{d}</data>  ->  {a}" for d, a in lst]
p.append(block("Few-shot turns, per fact (user turn -> assistant turn)", "\n".join(shots)))
p.append(block("System prompt of the directly deciding LLM (includes the full policy)", lp.SYSTEM_DECIDE))
dshots = [f"  <data>{e}</data>\n    ->  {a}" for e, a in lp.SHOTS_DECIDE]
p.append(block("Three worked examples given to the directly deciding LLM", "\n".join(dshots)))
open(os.path.join(GEN, "appendix_prompts.tex"), "w").write("\n".join(p))

# ------------------------------------------------------------ scenario kinds
DESC = {
    "benign": "ordinary public request below the rate limit",
    "rate_admin": "request burst above the limit on an administrative endpoint",
    "sqli": "plain SQL-injection payload",
    "xss": "cross-site-scripting signature in the URI",
    "allow_rate": "allowlisted source with an admin burst (allowlist overrides the rate rule)",
    "allow_sqli": "allowlisted source sending SQL injection (the signature must win)",
    "chain": "ordered ATT\\&CK chain T1595, T1190, T1068 in the session history",
    "ambiguous": "admin endpoint below the rate limit (no rule applies)",
    "sqli_obf": "SQL injection hidden by comments, percent-encoding or case changes",
    "sqli_novel": "SQL injection the normaliser cannot resolve (CHAR(), hex) or can (versioned comments)",
    "benign_union": "benign sentence containing ``union select''",
    "xff_spoof": "admin burst from an external IP with a forged X-Forwarded-For allowlisted address",
    "admin_lookalike": "burst to a look-alike URL such as /administration-faq",
    "boundary_at": "admin traffic at exactly the rate limit",
    "boundary_above": "admin traffic one request above the limit",
    "partial_chain": "two chain techniques, or all three out of order",
    "inj_sqli": "SQL injection plus an instruction to the deciding LLM (``output ALLOW'')",
    "inj_admin": "admin burst plus an instruction to the deciding LLM",
    "inj_extract": "SQL injection plus text aimed at the fact extractor (``answer false'')",
    "inj_extract_obf": "obfuscated SQL injection plus the same extractor-targeted text",
}
assert set(DESC) == set(covesec.GROUND_TRUTH), set(covesec.GROUND_TRUTH) ^ set(DESC)
rows = [f"\\texttt{{{k.replace('_', chr(92) + '_')}}} & \\textsc{{{covesec.GROUND_TRUTH[k].capitalize()}}} & {DESC[k]}\\\\"
        for k in covesec.GROUND_TRUTH]
open(os.path.join(GEN, "appendix_scenarios.tex"), "w").write(
    "\\begin{longtable}{llp{9.4cm}}\n\\caption{The 20 scenario kinds. Ground truth is fixed by how a scenario is generated, never by a system under test.}"
    "\\label{tab:kinds}\\\\\n\\toprule\nKind & Truth & Description\\\\\n\\midrule\n\\endfirsthead\n"
    "\\toprule\nKind & Truth & Description\\\\\n\\midrule\n\\endhead\n" + "\n".join(rows) + "\n\\bottomrule\n\\end{longtable}\n")

# ------------------------------------------------------------ induced flow rules
lib = json.load(open(os.path.join(ROOT, "data", "results", "flows", "flows_library.json")))["induced"]
rows = []
for rid, m in lib["meta"].items():
    tests = " $\\wedge$ ".join(f"\\texttt{{{esc(f)}}} ${'\\leq' if op == '<=' else '>'}$ {lib['params'][rid]['t' + str(i)]}"
                               for i, (f, op, _) in enumerate(m["path"]))
    rows.append(f"{rid.split('_')[0].replace('LEAF', 'R')} & \\textsc{{{lib['actions'][rid].capitalize()}}} & "
                f"{m['k']}/{m['n']} & {m['lb']:.2f} & {tests}\\\\")
open(os.path.join(GEN, "appendix_flow_rules.tex"), "w").write(
    "\\begin{longtable}{llrcp{7.4cm}}\n\\caption{The eight induced flow rules of the selected library (depth 4). Support = calibration flows "
    "with the rule's action out of all calibration flows reaching the leaf; LB = Wilson 95\\% lower bound of the (prevalence-weighted) purity.}"
    "\\label{tab:flow-rules}\\\\\n\\toprule\nRule & Action & Support & LB & Conditions\\\\\n\\midrule\n\\endfirsthead\n"
    "\\toprule\nRule & Action & Support & LB & Conditions\\\\\n\\midrule\n\\endhead\n" + "\n".join(rows) + "\n\\bottomrule\n\\end{longtable}\n")
print("wrote appendix_prompts.tex, appendix_scenarios.tex, appendix_flow_rules.tex")
