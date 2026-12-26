# Bundle: "What Helps Detect Unseen DoH Tunnelling Tools?" (paper 1) — code, paper source, transcribed results

Everything here was produced in a chat session. The experiments ran in the user's Google Colab; the data and the saved
result files live in the user's Google Drive and were **not** accessible from where this bundle was assembled.

## What is in this zip
| Folder | Content | Status |
|---|---|---|
| `paper/doh_unseen_tool_study.tex` | Full IEEEtran manuscript (bibliography embedded) | Body compiled cleanly with an article-class stand-in; `IEEEtran.cls` itself was not available here, so compile once in Overleaf. Needs `fig_robustness.png` and `fig_fewshot.png` (made by script 11) |
| `paper/original_draft/ieee_encrypted_traffic.pdf` | The original "CausalTAD" draft you uploaded | Archived. Its claims (12.4% F1, 22.3% robustness, >95% under obfuscation) were never supported and are not in paper 1 |
| `code/` | All experiment scripts, in run order | Transcribed from the Colab cells that actually ran. Syntax-checked here, **not re-run** (no data, no GPU) |
| `results_transcribed/` | The result tables (CSV) and text outputs | Typed in from the notebook outputs pasted in the chat. The authoritative versions are the files in your Drive (see `MANIFEST_DRIVE.md`) |
| `docs/` | Novelty statement, candidate follow-up papers, venue notes, and `novelty_literature_check_nov2026.md` (what the 25 Nov search changed) | Written for this bundle |

## Run order (Colab; mount Drive first)
1. Download the four DoHBrw-2020 zips in a normal browser (the server returns 403 to scripts) and upload them to `Drive/causaltad/doh_raw/` — links in `MANIFEST_DRIVE.md`.
2. `bash code/02_doh_extract.sh`
3. `python code/03_doh_windows.py` → `windows_doh.pkl`; then `python code/03_doh_windows.py --benign2` (needs session 2 extracted, see the comment in script 02) → `windows_benign2.pkl`
4. `python code/04_robustness_gpu.py` (GPU, ~25 min) → `robustness_v2.pkl`
5. CPU scripts, in order: `05`, `06`, `07`, `08`, `09` (each 8–60 min, resumable; progress saved after every fold)
6. `python code/10_confound_checks.py server|session2|handshake`
7. `python code/11_make_paper_assets.py` → CSV tables and both figures in `Drive/causaltad/paper_assets/`
8. Efficiency table: `python code/12_efficiency_cpu.py` (CPU, ~10-15 min) -> `paper_assets/T6_efficiency_cpu.csv`
9. Paper 2 go/no-go (not part of paper 1): `python code/13_adaptive_attack_gonogo_cpu.py`
10. Attacker-only evaluation of all models (closes the threat-model gap in paper 1; baseline for paper 2): `python code/14_attacker_only_all_models.py` (GPU recommended)
11. Paper 2 main experiment (adaptive attacker + adversarial training; ~2 h on CPU, estimate): `python code/15_paper2_main.py`
12. Paper 2 extension, adversarial training that also perturbs benign windows: `python code/17_paper2_atb_extension.py` (needs script 15's results; ~30 min on a GPU, estimate); paired analysis of script 15: `code/16_paper2_paired_analysis.py`
13. Optional preliminary check: `python code/01_ustc_flows_and_baselines.py parse|baselines|gnn` (needs USTC-TFC2016 pcaps in `/content/ustc`)

Environment variables: `CAUSALTAD_BASE` (folder holding the pickles; default is the Colab Drive path), `CTAD_REQUIRE_GPU=0` to allow CPU runs.
Install: `pip install -r code/requirements.txt`.

## Fastest way to reproduce the paper's numbers without the raw captures
Download only `windows_doh.pkl` (and `windows_benign2.pkl`) from Drive, set `CAUSALTAD_BASE`, and run scripts 04–11.
The raw PCAPs (about 10.6 GB zipped) are only needed to rebuild the windows.

## Known gaps and caveats (read before submitting)
- The scripts were assembled from notebook cells after the fact. Run each once and compare with `results_transcribed/` before trusting the bundle.
- The **handshake control** in the paper came from an earlier notebook cell that was never saved as a script. `10_confound_checks.py handshake` re-implements it; numbers may differ slightly, so update the paper's table if they do.
- CPU and GPU runs give different numbers for the same model (CNN, all-three perturbation: 0.956 GPU vs 0.940 CPU). Never compare across devices.
- The Drive copy of `ctad_lib.py` is the version that ran. The copy here differs only in the two changes listed at the top of the file.
- Random seeds are fixed in the code, but GPU nondeterminism and library versions can still change results in the third decimal.
- Placeholders in the paper (authors, repository URL, acknowledgments) and five `% VERIFY` references still need your attention.
