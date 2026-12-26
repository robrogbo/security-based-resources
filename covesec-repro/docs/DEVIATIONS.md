# Protocol deviations and changes made after seeing results

Honest record of everything that was changed after looking at results. All changes happened **before the frozen LLM-tier test** unless stated otherwise.

## LLM tier
| # | Change | Evidence / reason | Where |
|---|---|---|---|
| 1 | Prompts v1 -> v2 -> v3 (v3 = chat-format few-shot, no trailing marker, no Python-list literal next to the data) | Probe of 28 known cases: Llama 12/28 (v1), 13/28 (v2), 27/28 (v3); Qwen 19 -> 25. Llama echoed prompt text and answered "no attack" to almost every payload. | `data/archive/superseded/llm_dev_history/`, `data/results/llm/probe_*.json` |
| 2 | The directly deciding LLM baseline received the full policy and three worked examples | A first baseline without the policy was an unfair strawman (13% correct on dev) | `src/llm_pipeline.py` (`SYSTEM_DECIDE`) |
| 3 | Deterministic normaliser now unwraps MySQL versioned comments instead of deleting them | Dev inspection: the normalised view removed the attack text of `/*!50000UNION*/` payloads | `src/covesec.py` (`normalize`) |
| 4 | Two scenario kinds aimed at the fact extractor were added (`inj_extract`, `inj_extract_obf`) | Qwen's extractor was fooled by generic injected text in the probe; generic injections did not test the extractor | `src/covesec.py` |
| 5 | Outcome taxonomy split from five to six categories (`missed_alert`, `escalated` separated from `other`) | An ambiguous `other` bucket in dev tables; changed before any real-model test | `src/covesec.py` (`outcome`) |
| 6 | Z3 encoding fixed: abstentions must be `ALERT`, and the cited rule (not only the action) must win | The first real-Z3 fault-injection run rejected only 82.3% of wrong conclusions; the Python reference engine had hidden the gap. A `wrong_rule` fault was added. | `src/covesec.py` (`z3_entails`) |
| 7 | Primary configuration (factored, raw view, v3) was fixed from the dev evidence before the test; ablations (normalised view, joint) specified at the same time | - | notebook 01 |
| 8 | Early inspection tables listed every event instead of only errors (`df.gt` is a pandas method, not the column) | Analysis bug in an inspection cell only; no reported number depended on it | superseded logs |

## Flow tier
| # | Change | Evidence / reason | Where |
|---|---|---|---|
| 9 | Hand-written rules redesigned (volume guard, slow-connection rule, positive-evidence ALLOW) | Dev profiling: packet rate is meaningless on 2-packet flows; slow DoS looked benign | `src/flows.py` |
| 10 | Selection rule changed once: added a false-block bound and moved to the dataset mix with prevalence weighting and an asymmetric ALLOW threshold | The first selection (superseded) chose a library of only BLOCK rules, which scores 82% on a class-imbalanced validation set by predicting BLOCK; the 100% benign alert burden exposed it. Changed **after validation, before any test data** | `data/archive/superseded/flows_first_selection/`, `data/logs/flows/F2_select_v2.txt` |
| 11 | The strict operating point (no ALLOW rule) was added before the frozen test | to show the safe-fail extreme | notebook 02 |
| 12 | Feature ablations were specified **after** the frozen test, motivated by inspecting the selected rules (a TCP-window test that looks like a tool fingerprint). Selection used validation data only, but the ablations were evaluated on the same test samples. | Treat the ablation as exploratory robustness analysis | `data/logs/flows/F4_ablation.txt` |
| 13 | The hand-written baseline was re-tuned at the dataset mix in the second selection run | consistency with the induced rules | `data/logs/flows/F2_select_v2.txt` |

## Not done
No correction for multiple comparisons; no repeated sampling or seeds on the test sets; no human evaluation of explanations; no latency benchmark; quantisation effects not studied.
