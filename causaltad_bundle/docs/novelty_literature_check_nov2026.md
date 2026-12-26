# Literature check, 25 Nov 2026 (web search; abstracts and snippets only, NOT full papers: verify before citing)

## Effect on paper 1's novelty claims
- Leave-one-attack-family-out (LOAO) evaluation already exists in general intrusion detection. Example found: arXiv:2611.00713
  (Zaro, Nov 2026), "Adversarial Robustness Is Not Zero-Day Generalization", CIC-IDS2017, RF / XGBoost / 1D-CNN / FT-Transformer, five seeds,
  LOAO versus feature-perturbation robustness. Paper 1 now cites it and differs by setting: DoH tunnelling, header-and-timing windows, TCP-consistent packet perturbations.
- DoHBrw-2020 papers found in this search evaluate in-distribution (tool identification or detection, accuracies about 98-99%); I found no leave-one-tool-out DoH study. A search is not proof of absence.
- Moure-Garrido et al. report that dns2tcp produces many connections too brief for their detector. Paper 1's windows exclude connections under 32 packets; this is now stated as a limitation.

## Effect on the planned paper 2 (medical-IoT leave-one-attack-out): NOT novel as framed
LOAO on IoMT data already appears at least four times in search results:
1. GitHub companion repo "Unseen-Attack Detection in the Internet of Medical Things: A Leave-One-Attack-Out Evaluation of Sequence Models, Energy Scores and Feature-Space Profiles" (CICIoMT2024 Wi-Fi/MQTT, 5 held-out classes, 3 models, 5 seeds, 75 runs).
2. Scientific Reports 2026 article on explainable zero-day detection with transformers (CICIoMT2024 + WUSTL-EHMS-2020, leave-one-attack-type-out).
3. arXiv:2508.12470, BiGRU-LSTM-attention, LOAO across CICIoMT2024 and other datasets.
4. MDPI Applied Sciences 2026, PCA + one-class SVM, LOAO on ECU-IoHT.
Remaining niches would have to be argued from scratch (simple compute-matched baselines, shortcut audit of CICIoMT2024, cost), and none is verified as open.

## Revised paper 2 default
Sequel to paper 1 on DoH: adaptive attacker with protocol-consistent, budgeted perturbations (go/no-go script: code/13_adaptive_attack_gonogo_cpu.py).

## Paper 2 go/no-go result (script 13, seed 0, 300 malicious + 2,000 benign windows per tool, threshold at 1% false alarms on clean benign windows)
Mean share of malicious windows detected: CNN clean 0.894 -> fixed perturbation 0.341 -> adaptive (best of 40) 0.149;
RF clean 0.543 -> 0.499 -> 0.240. Per-tool numbers: results_transcribed/paper2_adaptive_gonogo.csv.
Verdict: go, with caveats (one seed, weak random-search attacker, arbitrary budget, feasibility of the perturbations for a real tunnel untested).

## Correction applied to paper 1 after this result
The robustness experiments in paper 1 perturbed BOTH benign and malicious test windows (check ctad_lib.run_robustness: `te` holds both classes).
That measures ranking stability under a uniform shift, not attacker evasion. The manuscript now says so (protocol, subsection title, limitations),
adds a single-seed attacker-only / 1%-false-alarm table (Table "opoint"), and lists AUC-as-main-metric as a limitation.
Still to do before submission: compute TPR at 1% false alarms for all seven models and all seeds (not only RF and CNN, one seed), with perturbation on malicious windows only.

## Attacker-only evaluation, all seven models (script 14; CPU; 3 tools x 3 seeds; threshold = 1% false alarms on clean benign)
Mean share of malicious windows detected, clean -> all three perturbations (perturbation on malicious windows only):
RF .567 -> .494; CNN .901 -> .363; chain .892 -> .319; dependency .847 -> .371; chain binned .772 -> .521; dependency binned .696 -> .520; message graph .636 -> .487.
Reading: raw-timing models (CNN, chain, dependency) lose about half; RF, binned graphs and message graph lose 0.07-0.25 but start lower.
Spread across runs is large (std 0.22-0.32); NO paired analysis yet. Not compared with the GPU uniform-perturbation table (different device).
Paper 1 now reports this as a full subsection (Table "attacker") and its abstract/discussion/conclusion/limitations were updated accordingly.
Not yet tested in this setting: the binned-timing CNN. Still to do: paired bootstrap over the 9 runs; adversarial-training defence; adaptive attacker for all models (paper 2).
