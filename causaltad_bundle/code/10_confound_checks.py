# Confound and shortcut checks (paper Section "Shortcut and confound checks").
#   python 10_confound_checks.py server     RF: hold out each malicious server label; predict server label from a window
#   python 10_confound_checks.py session2   RF trained on benign session 1, tested on benign session 2 (needs windows_benign2.pkl)
#   python 10_confound_checks.py handshake  first-window-only and no-SYN controls (RE-IMPLEMENTATION, see note)
# NOTE on 'handshake': the numbers in the paper's handshake table came from an earlier notebook cell with the
# same models and split logic but not saved as a script. This file re-implements the control on top of ctad_lib.py;
# rerun it and update the table if numbers differ slightly.
import os, sys, pickle, numpy as np, pandas as pd
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
srv = np.array([d['srv'] for d in doh])

def stage_server():
    print("malicious windows per server label:")
    print(pd.Series(srv[y == 1]).value_counts().to_string())
    print("\nTEST 1: hold out one malicious server label (RF, 3 seeds)")
    rows = []
    for hold in sorted(set(srv[y == 1])):
        te_m = ALL[(y == 1) & (srv == hold)]
        if len(te_m) < 300:
            continue
        aucs = []
        for s in (0, 1, 2):
            ben_tr, ben_te = split_groups(ALL[y == 0], 0.7, s)
            tr_m = ALL[(y == 1) & (srv != hold)]
            tr = np.concatenate([tr_m, ben_tr]); te = np.concatenate([te_m, ben_te])
            rf = RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(X[tr], y[tr])
            aucs.append(roc_auc_score(y[te], rf.predict_proba(X[te])[:, 1]))
        rows.append({'held-out server': hold, 'malicious windows': len(te_m), 'AUC': f"{np.mean(aucs):.3f}±{np.std(aucs):.3f}"})
    print(pd.DataFrame(rows).to_string(index=False))
    print("\nTEST 2: predict the server label from malicious windows, within each tool")
    rows = []
    for tool in ['dns2tcp', 'dnscat2', 'iodine']:
        mal = ALL[(y == 1) & (cls == tool)]
        tr, te = split_groups(mal, 0.7, 0)
        rf = RandomForestClassifier(200, random_state=0, n_jobs=-1).fit(X[tr], srv[tr])
        acc = (rf.predict(X[te]) == srv[te]).mean()
        base = pd.Series(srv[te]).value_counts(normalize=True).iloc[0]
        rows.append({'tool': tool, 'server labels': len(set(srv[mal])), 'accuracy': f"{acc:.3f}", 'always-guess-majority': f"{base:.3f}"})
    print(pd.DataFrame(rows).to_string(index=False))

def stage_session2():
    b2 = pickle.load(open(BASE + '/windows_benign2.pkl', 'rb'))
    X2 = np.array([stats(d['pkts']) for d in b2])
    rows = []
    for s in (0, 1, 2):
        mal_tr, mal_te = split_groups(ALL[y == 1], 0.7, s)
        ben_tr, ben_te = split_groups(ALL[y == 0], 0.7, s)
        tr = np.r_[mal_tr, ben_tr]
        rf = RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(X[tr], y[tr])
        p_mal = rf.predict_proba(X[mal_te])[:, 1]; p_b1 = rf.predict_proba(X[ben_te])[:, 1]; p_b2 = rf.predict_proba(X2)[:, 1]
        rows.append({'seed': s,
                     'AUC vs benign (same session)': roc_auc_score(np.r_[np.ones(len(p_mal)), np.zeros(len(p_b1))], np.r_[p_mal, p_b1]),
                     'AUC vs benign (new session)': roc_auc_score(np.r_[np.ones(len(p_mal)), np.zeros(len(p_b2))], np.r_[p_mal, p_b2]),
                     'false alarms, same session': (p_b1 > 0.5).mean(), 'false alarms, new session': (p_b2 > 0.5).mean()})
    print(pd.DataFrame(rows).round(3).to_string(index=False))

def stage_handshake():
    win = np.array([d['win'] for d in doh])
    has_syn = np.array([((d['pkts'][:, 3].astype(int) & 0x02) > 0).any() for d in doh])
    print("Share of windows that are the first of their connection / contain a SYN packet:")
    print(pd.DataFrame({'cls': cls, 'first_window': win == 0, 'has_SYN': has_syn}).groupby('cls').mean().round(3))
    ensure_graphs(['chain', 'ctg'])
    def make_splits(IDX):
        def A(seed): return split_groups(IDX, 0.7, seed)
        def B(tool):
            def f(seed):
                ben = IDX[cls[IDX] == 'benign']; ben_tr, ben_te = split_groups(ben, 0.7, seed)
                other = IDX[(y[IDX] == 1) & (cls[IDX] != tool)]
                return np.concatenate([other, ben_tr]), np.concatenate([IDX[cls[IDX] == tool], ben_te])
            return f
        return A, B
    def evaluate(title, mk):
        res = {'RF': [], 'chain': [], 'ctg': []}
        for s in (0, 1, 2):
            tr, te = mk(s)
            rf = RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(X[tr], y[tr])
            res['RF'].append(roc_auc_score(y[te], rf.predict_proba(X[te])[:, 1]))
            for m in ['chain', 'ctg']:
                gm = train_gnn(m, tr, s)
                res[m].append(roc_auc_score(y[te], pred_gnn(gm, [G[m][i] for i in te])))
        print(f"\n{title}")
        for k, v in res.items():
            print(f"   {k:6s} AUC {np.mean(v):.3f}±{np.std(v):.3f}")
    for name, IDX in [("CONTROL 1 (first window of each connection only)", np.where(win == 0)[0]),
                      ("CONTROL 2 (no SYN packet in the window)", np.where(~has_syn)[0])]:
        print("\n" + "#" * 70 + f"\n{name}: {len(IDX)} windows")
        A, B = make_splits(IDX)
        evaluate("PROTOCOL A: seen attacks", A)
        for tool in ['dns2tcp', 'dnscat2', 'iodine']:
            evaluate(f"PROTOCOL B: unseen {tool}", B(tool))

if __name__ == '__main__':
    {'server': stage_server, 'session2': stage_session2, 'handshake': stage_handshake}[sys.argv[1]]()
