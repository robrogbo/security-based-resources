# Paired analysis for paper 2 (no training). Reads BASE/paper2_main_partial.pkl written by 15_paper2_main.py.
import os, pickle, numpy as np, pandas as pd
BASE = os.environ.get('CAUSALTAD_BASE', '/content/drive/MyDrive/causaltad')
done = pickle.load(open(BASE + '/paper2_main_partial.pkl', 'rb'))
atb = pickle.load(open(BASE + '/paper2_atb_partial.pkl', 'rb')) if os.path.exists(BASE + '/paper2_atb_partial.pkl') else {}
keys = sorted(k for k in done if (not atb or k in atb)); tools = sorted({k[0] for k in keys}); rng = np.random.RandomState(0)
def v(n, f): return np.array([f((atb if n.endswith('ATb') else done)[k][n]) for k in keys])
def contrast(a, b, f):
    d = v(a, f) - v(b, f)
    boot = [rng.choice(d, len(d)).mean() for _ in range(10000)]
    lo, hi = np.percentile(boot, [2.5, 97.5])
    td = [np.mean([d[i] for i, k in enumerate(keys) if k[0] == t]) for t in tools]
    return d.mean(), lo, hi, int((d > 0).sum()), int(sum(x > 0 for x in td))
M = {'clean': lambda r: r['clean'], 'adaptive q=100': lambda r: r['adaptA'][100], 'family B q=50': lambda r: r['adaptB'][50],
     'false alarms, perturbed benign': lambda r: r['fpr_perturbed_benign']}
pairs_at = [('RF+AT', 'RF'), ('CNN1D+AT', 'CNN1D'), ('CNN1D_q+AT', 'CNN1D_q'), ('ctg_q+AT', 'ctg_q'), ('msg+AT', 'msg')]
pairs_atb = [('RF+ATb', 'RF+AT'), ('CNN1D+ATb', 'CNN1D+AT'), ('CNN1D_q+ATb', 'CNN1D_q+AT'), ('ctg_q+ATb', 'ctg_q+AT'), ('msg+ATb', 'msg+AT'),
             ('RF+ATb', 'RF'), ('CNN1D+ATb', 'CNN1D'), ('CNN1D_q+ATb', 'CNN1D_q'), ('ctg_q+ATb', 'ctg_q'), ('msg+ATb', 'msg'),
             ('ctg_q+ATb', 'CNN1D_q+ATb'), ('ctg_q+ATb', 'CNN1D+ATb')]
pairs_ud = [('CNN1D', 'msg'), ('CNN1D', 'CNN1D_q'), ('ctg_q', 'msg'), ('CNN1D', 'RF'), ('ctg_q', 'CNN1D'), ('ctg_q', 'chain')]
groups = [("Adversarial training minus base model", pairs_at), ("Undefended detector comparisons", pairs_ud)]
if atb:
    groups.append(("+ATb (malicious and benign augmentation) comparisons", pairs_atb))
for title, pairs in groups:
    for mname, f in M.items():
        rows = []
        for a, b in pairs:
            m, lo, hi, nr, nt = contrast(a, b, f)
            rows.append({'A': a, 'B': b, 'mean A-B': m, '95% CI (9 runs)': f"[{lo:+.3f}, {hi:+.3f}]", 'A higher in runs': f"{nr}/{len(keys)}", 'A higher in tools': f"{nt}/{len(tools)}"})
        print(f"\n{title}: {mname}")
        print(pd.DataFrame(rows).round(3).to_string(index=False))
