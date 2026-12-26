# Reads the saved result pickles and writes every table (CSV) and both figures used in the paper
# into BASE/paper_assets.  No training; takes under a minute.  Needs matplotlib.
import pickle, os, numpy as np, pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

BASE = os.environ.get('CAUSALTAD_BASE', '/content/drive/MyDrive/causaltad')
OUT = BASE + '/paper_assets'; os.makedirs(OUT, exist_ok=True)
PERT = ['clean', 'padding', 'jitter', 'injection', 'all three']
rng = np.random.RandomState(0)

# T1: robustness (GPU, 3 seeds, 3 tools = 9 values)
res = pickle.load(open(BASE + '/robustness_v2.pkl', 'rb'))
tools = list(res.keys()); methods = list(res[tools[0]].keys())
vals = {m: {p: np.array([[r[0] for r in res[t][m][p]] for t in tools]).ravel() for p in PERT} for m in methods}
T1 = pd.DataFrame({m: {p: f"{vals[m][p].mean():.3f}±{vals[m][p].std():.3f}" for p in PERT} for m in methods}).T
T1d = pd.DataFrame({m: {p: vals[m]['clean'].mean() - vals[m][p].mean() for p in PERT[1:]} for m in methods}).T.round(3)
print(T1); print(T1d)
T1.to_csv(OUT + '/T1_robustness_gpu.csv'); T1d.to_csv(OUT + '/T1b_robustness_drop_gpu.csv')

# T2: CNN raw vs binned timing (CPU)
cq = pickle.load(open(BASE + '/robustness_cnn_q_partial.pkl', 'rb'))
v2 = ['CNN1D', 'CNN1D_q']
V2 = {v: {p: np.array([cq[k][v][p][0] for k in cq]) for p in PERT} for v in v2}
T2 = pd.DataFrame({v: {p: f"{V2[v][p].mean():.3f}±{V2[v][p].std():.3f}" for p in PERT} for v in v2}).T
print(T2); T2.to_csv(OUT + '/T2_cnn_binned_cpu.csv')

# few-shot
cols = ['tool', 'seed', 'K', 'rep', 'method', 'AUC', 'F1']
mk = lambda d: pd.DataFrame([r for rows in d.values() for r in rows], columns=cols)
old   = mk(pickle.load(open(BASE + '/fewshot_cnn_partial.pkl', 'rb')))
ctrl  = mk(pickle.load(open(BASE + '/fewshot_control_partial.pkl', 'rb')))
more  = mk(pickle.load(open(BASE + '/fewshot_moreseeds_partial.pkl', 'rb')))
extra = mk(pickle.load(open(BASE + '/fewshot_extradata_partial.pkl', 'rb')))
main = pd.concat([old, ctrl])
order3 = ['random encoder', 'SSL pretrained', 'supervised', 'supervised, 14 epochs', 'SSL + supervised', 'RF on support']
for metric in ['AUC', 'F1']:
    T3 = main.pivot_table(index='method', columns='K', values=metric, aggfunc='mean').loc[order3].round(3)
    print(T3); T3.to_csv(OUT + f'/T3_fewshot_{metric}.csv')

allp = pd.concat([old, ctrl, more])
allp = allp[allp.method.isin(['SSL + supervised', 'supervised, 14 epochs']) & allp.K.isin([1, 5, 20])]
rows = []
for metric in ['AUC', 'F1']:
    piv = allp.pivot_table(index=['tool', 'seed', 'K'], columns='method', values=metric, aggfunc='mean')
    fold = (piv['SSL + supervised'] - piv['supervised, 14 epochs']).reset_index(name='diff')
    for K in (1, 5, 20):
        v = fold[fold.K == K]['diff'].values
        boot = [rng.choice(v, len(v)).mean() for _ in range(10000)]
        lo, hi = np.percentile(boot, [2.5, 97.5])
        rows.append({'metric': metric, 'K': K, 'folds': len(v), 'mean': v.mean(), 'median': np.median(v),
                     'CI_lo': lo, 'CI_hi': hi, 'folds_SSL_better': int((v > 0).sum()),
                     'mean_without_largest': np.sort(v)[:-1].mean()})
T4 = pd.DataFrame(rows).round(3); print(T4); T4.to_csv(OUT + '/T4_ssl_vs_control.csv', index=False)

ref = pd.concat([old[old.method == 'SSL + supervised'], ctrl])
ref = ref[ref.K.isin([1, 5, 20]) & (ref.rep < 3) & ref.seed.isin([0, 1, 2])]
allx = pd.concat([ref, extra])
order5 = ['supervised, 14 epochs', 'SSL + supervised', 'SSL(+benign2) + supervised', 'SSL(+target unlabeled) + supervised']
T5 = allx.pivot_table(index='method', columns='K', values='AUC', aggfunc='mean').loc[order5].round(3)
print(T5); T5.to_csv(OUT + '/T5_extra_unlabeled.csv')

# figures
plt.figure(figsize=(7.2, 4.2))
for m in methods:
    plt.plot(PERT, [vals[m][p].mean() for p in PERT], marker='o', label=m)
plt.ylabel('AUC (unseen tunnelling tool)'); plt.xlabel('test-time perturbation'); plt.grid(alpha=.3)
plt.legend(ncol=2, fontsize=8); plt.title('Robustness to perturbation (GPU run, 3 seeds)')
plt.savefig(OUT + '/fig_robustness.png', dpi=200, bbox_inches='tight'); plt.close()

plt.figure(figsize=(6.4, 4.2))
Ks_all = sorted(main.K.unique())
for m in order3:
    plt.plot(Ks_all, [main[(main.method == m) & (main.K == k)].AUC.mean() for k in Ks_all], marker='o', label=m)
plt.xscale('log'); plt.xticks(Ks_all, [str(k) for k in Ks_all])
plt.xlabel('labeled examples per class (K)'); plt.ylabel('AUC (unseen tunnelling tool)'); plt.grid(alpha=.3)
plt.legend(fontsize=8); plt.title('Few-shot adaptation (CPU run, seeds 0-2)')
plt.savefig(OUT + '/fig_fewshot.png', dpi=200, bbox_inches='tight'); plt.close()
print("saved to:", OUT, sorted(os.listdir(OUT)))
