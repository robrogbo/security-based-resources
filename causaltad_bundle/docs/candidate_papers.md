# Candidate follow-up papers (collected from the chat; none has been started)

Context: the original draft (CausalTAD, a method paper) was not supported by experiments, so the work became paper 1 (an evaluation study).
These are the directions raised along the way. Costs are my estimates, not measurements.

| # | Candidate | Why it follows from paper 1 | What is needed | Compute / data | Risk |
|---|---|---|---|---|---|
| A | **Pitfalls checklist for evaluating encrypted-traffic detectors** (short / practical paper) | Reuses the shortcut findings: flow length on USTC, handshake presence, session and server-label checks, connection-level splits | Apply the same checks to 2-3 more public datasets; write a checklist and a small tool | CPU; downloads of extra datasets | Low; novelty depends on literature check |
| B | **Adaptive attacker against DoH tunnelling detectors** | Paper 1 only used random perturbations. Optimise padding/jitter/injection against a known or black-box detector under protocol constraints | Attack search (random search or gradient-free), constraints that keep TCP valid, evaluation of RF/CNN/graph models | CPU possible for RF/CNN, GPU helps | Medium; strongest follow-up, directly answers the main limitation |
| C | **Benign diversity: Chrome and other resolvers** | The remaining confound is one browser and one resolver | Download the Chrome and other-provider benign zips (large; the Firefox/Cloudflare zip was 9.3 GB), repeat the unseen-tool and confound checks | Large downloads; CPU/GPU | Medium; result could undermine or confirm paper 1 numbers |
| D | **Why graphs did not help** (three untested hypotheses) | Paper 1 lists explanations as hypotheses: short windows, redundant edges, raw timing on edges | Longer windows (128+ packets), edge-ablation, timing-bin ablation, synthetic data where structure is known to matter | GPU preferable | Medium; may be another negative result |
| E | **Pretraining at larger scale with header-only inputs, compared with adapted ET-BERT/YaTC** | Paper 1 only tested a tiny model and short pretraining | Much more unlabelled traffic, a transformer or larger encoder, baselines adapted to header/timing inputs | GPU, days of compute | High; heavy |
| F | **Other malware traffic datasets** (the original draft's Table II: CIC-IDS-2017, CIC-DDoS-2019, CIC-IoT-2023) | Tests whether paper 1's findings generalise; the draft's "fully encrypted" labels for some of these were doubtful | Verify encryption share of each dataset first; rerun protocol B with held-out attack families | Large downloads | Medium |
| G | **The original CausalTAD method paper** | Not recommended. No experiment supported it | Would need a graph design that actually beats a CNN under a fair protocol (D first) | - | Very high |

Suggested order: A (fastest, workshop-sized) -> B (strongest) -> C (validates everything). D, E, F only if A-C leave questions open.
