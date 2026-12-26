# Does more unlabeled pretraining data help? Variant A: + benign session 2 (windows_benign2.pkl).
# Variant B: + unlabeled windows of the target environment (TRANSDUCTIVE). Paper Table 7.
# Seeds 0-2, K in {1,5,20}, 3 support draws. Checkpoint: BASE/fewshot_extradata_partial.pkl
import os, copy
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
exec(open(os.path.join(HERE, 'fewshot_lib.py')).read(), globals())
Xq  = np.stack([seq_feat_q(d['pkts']) for d in doh])
b2  = pickle.load(open(BASE + '/windows_benign2.pkl', 'rb'))
Xb2 = np.stack([seq_feat_q(d['pkts']) for d in b2])

NA, NB = 'SSL(+benign2) + supervised', 'SSL(+target unlabeled) + supervised'
tools, seeds, Ks, R = ('dns2tcp', 'dnscat2', 'iodine'), (0, 1, 2), (1, 5, 20), 3
CK4 = BASE + '/fewshot_extradata_partial.pkl'
done4 = pickle.load(open(CK4, 'rb')) if os.path.exists(CK4) else {}
t0 = time.time()
for tool in tools:
    for s in seeds:
        if (tool, s) in done4:
            continue
        tr, pool = split_B(tool)(s)
        encA = pretrain_mae(np.concatenate([Xq[tr], Xb2]), s)
        encB = pretrain_mae(np.concatenate([Xq[tr], Xq[pool]]), s)          # unlabeled target windows (transductive)
        mA = fit(copy.deepcopy(encA), Xq[tr], y[tr], 6, s)
        mB = fit(copy.deepcopy(encB), Xq[tr], y[tr], 6, s)
        Z = {NA: embed(mA, Xq[pool]), NB: embed(mB, Xq[pool])}
        yp, gp = y[pool], grp[pool]
        rows = []
        for K in Ks:
            for r in range(R):
                rr = np.random.RandomState(10000 * s + 100 * K + r)
                sup, test = draw_support(yp, gp, K, rr)
                for n in Z:
                    sc = proto_scores(Z[n][sup], yp[sup], Z[n][test])
                    rows.append((tool, s, K, r, n, roc_auc_score(yp[test], sc), f1_score(yp[test], sc > 0)))
        done4[(tool, s)] = rows
        pickle.dump(done4, open(CK4, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time()-t0)/60:.1f} min)")

old  = pickle.load(open(BASE + '/fewshot_cnn_partial.pkl', 'rb'))
ctrl = pickle.load(open(BASE + '/fewshot_control_partial.pkl', 'rb'))
ref = pd.concat([mk_df(old).query("method == 'SSL + supervised'"), mk_df(ctrl)])
ref = ref[ref.K.isin(Ks) & (ref.rep < R) & ref.seed.isin(seeds)]
allm = pd.concat([ref, mk_df(done4)])
order = ['supervised, 14 epochs', 'SSL + supervised', NA, NB]
print("\nAUC, mean over tools / seeds / repeats")
print(allm.pivot_table(index='method', columns='K', values='AUC', aggfunc='mean').loc[order].round(3).to_string())
rng = np.random.RandomState(0)
piv = allm.pivot_table(index=['tool', 'seed', 'K'], columns='method', values='AUC', aggfunc='mean')
for variant, base in [('SSL + supervised', 'supervised, 14 epochs'), (NA, 'SSL + supervised'),
                      (NB, 'SSL + supervised'), (NB, 'supervised, 14 epochs')]:
    fold = (piv[variant] - piv[base]).reset_index(name='diff')
    rows = []
    for K in Ks:
        v = fold[fold.K == K]['diff'].values
        boot = [rng.choice(v, len(v)).mean() for _ in range(10000)]
        lo, hi = np.percentile(boot, [2.5, 97.5])
        rows.append({'K': K, 'folds': len(v), 'mean diff': v.mean(), '95% CI': f"[{lo:+.3f}, {hi:+.3f}]",
                     'variant better': f"{(v > 0).sum()} of {len(v)}"})
    print(f"\nPAIRED AUC difference: [{variant}] minus [{base}]")
    print(pd.DataFrame(rows).round(3).to_string(index=False))
