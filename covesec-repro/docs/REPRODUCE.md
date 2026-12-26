# Reproduction guide

## Level 0 - regenerate the paper's tables from the archive (minutes, CPU, no downloads)
```bash
pip install -r requirements.txt
make reproduce
```
What it checks:
1. `reproduce_deterministic.py` re-runs the deterministic tiers and verifier fault injection (600 scenarios) and requires the numbers to equal the archived Z3 log
   (`data/logs/llm/P0_selftest_v5.txt`). With `z3-solver` installed the derivation stage uses Z3; without it a Python reference engine is used and gives the same numbers.
2. `reproduce_llm_tables.py` recomputes the LLM-tier tables and statistics (Wilson intervals, exact McNemar tests) from
   `data/results/llm/test_<model>_v3_all.json` (250 events x 3 configurations x 2 models). The deterministic-only system is recomputed from the stored deterministic facts.
3. `reproduce_flow_tables.py` re-evaluates the frozen flow libraries on the archived test samples and compares 63 counts with `data/logs/flows/F3_test.txt` and `F4_ablation.txt`.
4. `make_appendix.py` regenerates the prompts, scenario table and flow-rule table from the code and archived libraries.
5. `check_paper_numbers.py` compares 93 numbers quoted in the paper text with the recomputed values. (The expected values are typed in that script; it is a cross-check, not a proof that the prose is right.)

## Level 1 - re-run the LLM tier (GPU; our runs took about 50 minutes for pass 1 and 35 for pass 2 on a Colab T4, with prompt caching)
1. Open `notebooks/01_llm_tier_gpu_colab.ipynb` in Google Colab with a T4 GPU.
2. Add a Colab secret `HF_TOKEN` (needed for `meta-llama/Llama-3.1-8B-Instruct`, a gated model).
3. Run cell 1 (it asks for `covesec.py`, `llm_pipeline.py`, `make_tables.py` from `src/`), cell 2, then cell 3 (pass 1: primary configuration), then cell 4 (pass 2: ablations).
   Stages are resumable: after a disconnect run cells 1, 2 and the pass cell again.
4. Each pass ends with a bundle zip with logs and per-event records.
Expect small differences: GPU kernels and library versions can change a few greedy outputs. Compare with `data/results/llm/`.

## Level 2 - re-run the flow tier (CPU, about an hour)
1. Open `notebooks/02_flow_tier_cpu_colab.ipynb` on a CPU runtime; run cells 1-3 (design, induction, selection), cell 4 with `CONFIRM_TEST = True` (frozen test), cell 5 (ablations).
2. The notebook downloads six daily files of CSE-CIC-IDS2018 from the public bucket (URL pattern in the notebook). Sampling is seeded (design 7, balanced test 2026, realistic test 2027).
3. Tree fitting depends on the scikit-learn version; `F3_test.txt` prints whether the rebuilt tree reproduces the selected library.

## Seeds and versions
Web tier: development seed 101, test seed 7. Flow tier: design seed 7, balanced test 2026, realistic test 2027. Code versions: covesec-v5-adaptive, llm_pipeline-v6-chat, flows-v4, flow_induce-v3
(selection ran with flow_induce-v2), make_tables-v2. Models: Qwen/Qwen2.5-7B-Instruct and meta-llama/Llama-3.1-8B-Instruct, 4-bit NF4, greedy decoding.
