# Results that exist only as pasted Colab output (not as saved CSV/pickle)

Transcribed by hand from the notebook outputs shown in the conversation. Regenerate with the script named in each
heading before submission, so that every number in the paper can be traced to a saved file.

## Protocol A (seen tools), first GPU run with raw-timing models (earlier notebook cell, not saved as a script)
AUC: RF 0.999, chain GNN 1.000, dependency GNN 0.995 (F1 at 0.5: 0.994 / 0.989 / 0.932).

## Handshake controls (script `10_confound_checks.py handshake`, re-implementation) — AUC, 3 seeds, raw timing
Share of windows that start a connection (= contain a SYN): benign 0.410, dns2tcp 0.125, dnscat2 0.148, iodine 0.130.

| Subset | Model | A: seen | B: dns2tcp | B: dnscat2 | B: iodine |
|---|---|---|---|---|---|
| First window only (11,902 windows) | RF | 0.999 | 0.990 | 1.000 | 0.912 |
| | chain | 1.000 | 1.000 | 1.000 | 1.000 |
| | dependency | 1.000 | 0.999 | 1.000 | 1.000 |
| No SYN (36,102 windows) | RF | 0.999 | 0.974 | 0.997 | 0.976 |
| | chain | 1.000 | 0.997 | 0.999 | 0.893 ± 0.060 |
| | dependency | 1.000 | 0.986 | 0.996 | 0.936 ± 0.036 |

## Server-label check (script `10_confound_checks.py server`)
Test 1, RF, one malicious server label held out: AUC 0.995–1.000 for all ten labels (doh1 … doh10).
Test 2, predicting the server label from a window: dns2tcp 0.585 vs majority 0.567; dnscat2 0.542 vs 0.536; iodine 0.678 vs 0.650.
Malicious windows per label: doh1 16,117; doh2 1,739; doh4 1,731; doh3 1,703; doh6 1,507; doh5 1,506; doh8 1,144; doh7 1,142; doh9 892; doh10 532.

## Second benign session (script `10_confound_checks.py session2`)
Session 2: 5,093,161 packets read, 63,824 connections, 68,772 windows (20,000 sampled).
RF AUC vs benign, same session 0.999 / 1.000 / 0.999; new session 0.999 / 1.000 / 0.999 (seeds 0,1,2).
False alarms: same session 0.007 / 0.008 / 0.008; new session 0.005 / 0.006 / 0.006.

## Extra unlabelled pretraining data (script `09_fewshot_extra_unlabeled_cpu.py`)
Paired AUC differences, 9 folds, K = 1 / 5 / 20:
- SSL+supervised minus supervised-14: +0.030 [+0.003,+0.075] / +0.009 [+0.000,+0.023] / +0.010 [+0.001,+0.024]
- (+benign2) minus SSL+supervised: −0.004 [−0.022,+0.010] / −0.001 [−0.004,+0.002] / −0.002 [−0.005,+0.001]
- (+target unlabelled) minus SSL+supervised: −0.018 [−0.054,+0.007] / −0.002 [−0.007,+0.002] / −0.001 [−0.003,+0.001]
- (+target unlabelled) minus supervised-14: +0.012 [+0.000,+0.024] / +0.008 [+0.000,+0.020] / +0.009 [+0.001,+0.021]
AUC at K=1 per tool (dns2tcp / dnscat2 / iodine): supervised-14 0.978/0.989/0.907; SSL+sup 0.985/0.990/0.989; +benign2 0.993/0.997/0.960; +target 0.990/0.998/0.921.

## Per-tool pretraining gain, 24 folds (script `08_fewshot_more_seeds_cpu.py`), AUC difference at K = 1 / 5 / 20
iodine +0.047 / +0.012 / +0.010; dns2tcp +0.013 / +0.002 / +0.002; dnscat2 +0.001 / +0.001 / 0.000.
F1: dns2tcp +0.014 / +0.003 / −0.002; dnscat2 +0.011 / +0.004 / +0.005; iodine +0.051 / +0.033 / +0.025.

## USTC-TFC2016 (script `01_ustc_flows_and_baselines.py`)
Flows parsed: 35,332 (24 captures). Five benign captures gave no multi-packet flows (one or two packets per 5-tuple): BitTorrent, Facetime, MySQL, Outlook, Skype.
Median packets per flow: FTP 8, Gmail 7, SMB 32, Weibo 32, WorldOfWarcraft 18; Cridex 32, Geodo 6, Htbot 15, Miuref 8, Neris 6, Nsis-ay 12, Shifu 8, Tinba 6, Virut 6, Zeus 9.
Random split: packet-count depth-2 tree acc 0.816 / F1 0.772 / AUC 0.826; random forest 1.000 / 1.000 / 1.000.
Unseen-class split (test Geodo, Shifu, Tinba, Gmail, WorldOfWarcraft; 3,749 flows): packet count F1 0.296 / AUC 0.841; RF F1 0.901 / AUC 1.000;
chain GNN F1 1.000 / AUC 1.000; dependency GNN F1 0.541±0.324 / AUC 0.991±0.012 (3 seeds, raw timing, 6 epochs).
