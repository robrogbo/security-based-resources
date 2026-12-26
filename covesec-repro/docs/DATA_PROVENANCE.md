# Data provenance

Every result in `data/results` and `data/logs` was extracted from a bundle in `data/raw_bundles/` (the zips are exactly as downloaded; `SHA256SUMS` records their hashes).

| Bundle | Contents | Used for |
|---|---|---|
| `bundle_A_llm_dev_prompt_probe.zip` | self-test, prompt probes (v1/v3), dev runs, v4 notebook | prompt history; `data/archive/superseded/llm_dev_history/` |
| `bundle_P1_llm_primary_test.zip` | self-test (final), dev + primary frozen test for both models | main LLM results |
| `bundle_P2_llm_ablations.zip` | all of P1 plus the ablations (normalised view, joint) and final tables | `data/results/llm/`, `data/logs/llm/` |
| `bundle_F1_flows_first_selection_SUPERSEDED.zip` | first flow selection (flawed criterion) | archive only |
| `bundle_F1b_flows_selection_final.zip` | corrected flow selection, library, selection grid | `data/results/flows/flows_library.json`, `flows_selection_grid.json`, `F2_select_v2.txt` |
| `bundle_F2_flows_frozen_test.zip` | frozen flow test, test samples, strict library | `flows_test_sets.json`, `flows_strict_library.json`, `F3_test.txt` |
| `bundle_F3_flows_ablation.zip` | feature ablations | `flows_ablation_libraries.json`, `F4_ablation.txt` |

Consistency checks run while archiving: the selected library, the strict library and the test samples are identical across the F1b, F2 and F3 bundles.

## Not in the bundles (and how to get them)
* **Raw model responses** (`cache_qwen25_7b.jsonl`, `cache_llama31_8b.jsonl`, in Google Drive `MyDrive/covesec/cache/`): every prompt hash and the exact model output. Copy them to `data/cache/` and they let `CachedClient` replay every LLM answer.
* **Flow design split** (`flows_design_seed7.json`): regenerated from seed 7 and the dataset by notebook 02 (excluded from bundles for size).
* **The CSE-CIC-IDS2018 files**: public; downloaded by notebook 02.
