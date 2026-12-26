# Compute-matched control: supervised model trained for 14 epochs (= 8 pretraining + 6 fine-tuning).
# Uses the identical support draws as script 06. Checkpoint: BASE/fewshot_control_partial.pkl
import os
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
exec(open(os.path.join(HERE, 'fewshot_lib.py')).read(), globals())
Xq = np.stack([seq_feat_q(d['pkts']) for d in doh])

tools, seeds, Ks, R = ('dns2tcp', 'dnscat2', 'iodine'), (0, 1, 2), (1, 5, 10, 20), 5
NAME = 'supervised, 14 epochs'
CK2 = BASE + '/fewshot_control_partial.pkl'
done2 = pickle.load(open(CK2, 'rb')) if os.path.exists(CK2) else {}
t0 = time.time()
for tool in tools:
    for s in seeds:
        if (tool, s) in done2:
            continue
        tr, pool = split_B(tool)(s)
        m14 = fit(CNN(), Xq[tr], y[tr], 14, s)
        Zp, yp, gp = embed(m14, Xq[pool]), y[pool], grp[pool]
        rows = []
        for K in Ks:
            for r in range(R):
                rr = np.random.RandomState(10000 * s + 100 * K + r)
                sup, test = draw_support(yp, gp, K, rr)
                sc = proto_scores(Zp[sup], yp[sup], Zp[test])
                rows.append((tool, s, K, r, NAME, roc_auc_score(yp[test], sc), f1_score(yp[test], sc > 0)))
        done2[(tool, s)] = rows
        pickle.dump(done2, open(CK2, 'wb'))
        print(f"done: unseen {tool}, seed {s}   ({(time.time()-t0)/60:.1f} min)")
