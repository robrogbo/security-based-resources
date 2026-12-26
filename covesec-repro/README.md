# CoVE-Sec: proof-carrying security decisions with Chain-of-Verification

Code, data and reproduction package for the paper
**"Interpretable Action Justification for Security Agents: A Verification Approach using Chain-of-Verification"**.

An LLM is treated as an *untrusted proposer*. Each fact behind a security decision is read in an isolated, least-context prompt, reconciled with a
deterministic extractor, and the action is derived by a trusted rule library and certified by a **three-stage verifier** (grounding, rule library,
SMT derivation check with Z3). Explanations are rendered from the certified proof, and the system **abstains** (`ALERT`, "no formal proof") when no
rule applies or the LLM and the extractor disagree.

## Results at a glance (frozen test, 250 events, primary configuration)

| System | Qwen2.5-7B correct / unsafe | Llama-3.1-8B correct / unsafe |
|---|---|---|
| LLM decides, policy in prompt | 73.6% / 14.8% (+6.8% false block) | 69.2% / 21.2% (+9.6% false block) |
| LLM facts + rules, no grounding | 81.6% / 10.0% | 96.4% / 3.6% |
| **CoVE-Sec** | 87.6% / **0.0%** (12.4% abstain) | 91.2% / **0.0%** (8.8% abstain) |

A deterministic system alone gets 94.8% but makes 13 wrong decisions that CoVE-Sec turns into abstentions. The zero-unsafe result holds for the raw view only
(the normalised-view ablation certified 6 wrong allows for Qwen). Real-traffic tier (CSE-CIC-IDS2018, realistic sample): induced rules block 79% of attack
flows with a proof and let 0.1% through; they rely partly on dataset-specific features and pass about half of infiltration flows. **Read the limitations in the
paper (Section 6) before reusing any number.**

## Repository layout

```
src/            the implementation (flat modules: covesec, llm_pipeline, flows, flow_induce, make_tables)
notebooks/      01 LLM tier (GPU, Colab), 02 flow tier (CPU, Colab); resumable, log everything to Drive
scripts/        reproduce_*.py (regenerate every table), check_paper_numbers.py, make_appendix.py, flatten_paper.py
tests/          unit tests (python -m unittest discover -s tests)
data/
  raw_bundles/  the seven result bundles exactly as downloaded from Colab (provenance)
  results/      organised per-event records, frozen libraries and test samples (final versions)
  logs/         organised logs of the final runs
  archive/superseded/   earlier runs kept for transparency (first prompts, first flow selection)
paper/          LaTeX sources, bibliography, generated tables, compiled PDF
docs/           REPRODUCE.md, DEVIATIONS.md, DATA_PROVENANCE.md, SUBMISSION_CHECKLIST.md
```

## Quick start (no GPU, no model, no dataset download)

```bash
pip install -r requirements.txt
make test         # unit tests
make reproduce    # regenerates every table/number from data/ and checks them against the archived logs and the paper text
make paper        # builds paper/main.pdf (needs a LaTeX installation)
```

`make reproduce` recomputes the LLM-tier tables from the per-event records, the flow-tier tables from the frozen libraries and archived test samples (63 counts are
checked against the archived logs), the deterministic tiers and verifier fault injection (re-run and compared with the archived Z3 log), and 93 numbers quoted in the paper text.

## Re-running the experiments

See `docs/REPRODUCE.md`. In short: the LLM tier needs a GPU (about 1.5 hours for both passes and both models on a free Colab T4 in our runs, with prompt caching; `notebooks/01_...`), a Hugging Face token for the gated Llama model,
and the flow tier needs the public CSE-CIC-IDS2018 files (the notebook downloads six daily files; about 2 GB) and runs on CPU.

## Data and licences

* Code: MIT (`LICENSE`). Confirm this choice with all authors before release.
* CSE-CIC-IDS2018 is **not** redistributed; follow its own terms. The archived test samples contain derived flow features and labels only.
* The scenario generator is synthetic; all attack strings are inert text. No network traffic was generated.
* Models (Qwen2.5-7B-Instruct, Llama-3.1-8B-Instruct) are not included; follow their licences.

## Known gaps

* The raw model responses (prompt-hash caches, `cache_*.jsonl` in the Colab Drive folder) are **not** in this archive because the result bundles excluded them.
  Adding them under `data/cache/` would allow bit-exact replay of every LLM answer (see `docs/DATA_PROVENANCE.md`).
* The flow-tier design split (`flows_design_seed7.json`) was not part of the bundles; it is regenerated deterministically from the seed and the dataset.
* Authors, affiliations, repository URL and release date are placeholders in `paper/main.tex` and `CITATION.cff`.

## Citation

See `CITATION.cff`.
