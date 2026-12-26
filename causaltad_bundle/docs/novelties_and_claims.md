# Paper 1: novelty statement and claims vs. evidence

## Where the contributions are stated in the manuscript
Introduction, "Contributions" list (four items); restated in the Conclusion. There is no paragraph literally titled
"novelty", and the paper deliberately makes **no "first" claim**: that needs a systematic literature search first
(see "Before claiming novelty" below).

## What is defensible as new (all empirical or methodological, none is a new detector)
1. **Evaluation protocol for DoH tunnelling detection**: fixed-length 32-packet windows (removes flow length as a feature),
   connection-level splits, one tunnelling tool held out at a time, few-shot threshold calibration from 20+20 labelled windows.
   Published work on this dataset that I found reports in-distribution results near ceiling (e.g. one study reports 99.99% binary accuracy).
2. **Controlled comparison of seven detectors under TCP-consistent perturbations** (padding, jitter, dummy-packet injection, all three).
   Finding: a 1D-CNN on the same windows matched or beat every graph model; a dependency graph with raw timing was least robust
   (AUC 0.887 under all three vs 0.956 for the CNN); timing bins helped graphs but not the CNN.
3. **Pretraining measured against a compute-matched control**: +0.021 AUC at K=1 (95% bootstrap [0.006, 0.037], 24 folds),
   +0.005 at K=5 (interval touches 0), concentrated on iodine; more unlabelled data did not help.
4. **Documented shortcuts and confounds with numbers**: flow length (USTC-TFC2016: packet-count tree AUC 0.826, RF 1.000 on random split),
   handshake presence (41% of benign windows vs 13-15% of tunnel windows), plus clean checks for capture session and server label.
5. **A reusable perturbation suite** (padding and injection that keep sequence/ack numbers valid). Only a contribution if the code is released.

## What is NOT novel
Graph representations of traffic (e.g. TFE-GNN, verified: WWW 2023), masked pretraining for traffic (ET-BERT, YaTC, verified),
prototypical few-shot classification, GIN-style GNNs. The original draft's headline claims (CausalTAD beats baselines by 12.4% F1 and 22.3% in
robustness) are unsupported by any experiment and were removed.

## Claims vs. evidence (what the paper says, at what strength)
| Claim | Evidence | Strength in the paper |
|---|---|---|
| Graph models do not beat a CNN (clean) | Table 3, 9 runs, spreads 0.009-0.017 | "no graph model exceeded the CNN" |
| No graph model is more robust than baselines | Table 3, absolute AUC 0.951-0.956 for four models | "we do not conclude any graph model is more robust" |
| Raw-timing dependency graph is least robust | 0.887±0.089, jitter drop 0.064 | stated as observation; explanation labelled hypothesis |
| Binning helps graphs but not the CNN | Tables 3 and 4 (different devices, within-device comparisons only) | "depends on the model family" |
| Pretraining helps at K=1 | 24 folds, interval excludes 0; ~3 independent tools | "small, concentrated at K=1 and on one tool" |
| More unlabelled data does not help | 9 folds, all intervals include 0 | "did not improve" |

## Before claiming novelty ("to our knowledge...")
- Do a literature search for prior unseen-tool or leave-one-tool-out evaluations on DoHBrw-2020 and other DoH datasets.
- Do a search for prior perturbation protocols that keep TCP numbering consistent.
- Only then add "to our knowledge" sentences; otherwise leave the contributions as they are.
