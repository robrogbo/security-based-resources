# Cost per 32-packet window (paper Table: computational cost). CPU, one thread, 2,000 windows.
# Output: printed table and BASE/paper_assets/T6_efficiency_cpu.csv
import os, io, time, pickle
os.environ.setdefault('CTAD_REQUIRE_GPU', '0')
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(HERE, 'ctad_lib.py')).read(), globals())
dev = 'cpu'
torch.set_num_threads(1)

rng = np.random.RandomState(0)
N = 2000
arrs = [doh[i]['pkts'] for i in rng.choice(len(doh), N, replace=False)]
tr, _ = split_B('iodine')(0)
tr = rng.choice(tr, 6000, replace=False)           # small training set: only the speed matters here

def timeit(f):
    t = time.perf_counter(); f(); return time.perf_counter() - t
def size_kb(model):
    b = io.BytesIO(); torch.save(model.state_dict(), b); return len(b.getvalue()) / 1024
def nparams(model): return sum(p.numel() for p in model.parameters())
rows = []

rf = RandomForestClassifier(200, random_state=0, n_jobs=1).fit(X[tr], y[tr])
t1 = timeit(lambda: [stats(a) for a in arrs]); Xs = np.array([stats(a) for a in arrs])
t2 = timeit(lambda: rf.predict_proba(Xs))
rows.append(('Random forest', t1, t2, len(pickle.dumps(rf)) / 1024, 0))

cnn = train_cnn(np.stack([seq_feat(doh[i]['pkts']) for i in tr]), y[tr], 0, epochs=1)
t1 = timeit(lambda: np.stack([seq_feat(a) for a in arrs])); Xc = np.stack([seq_feat(a) for a in arrs])
t2 = timeit(lambda: pred_cnn(cnn, Xc))
rows.append(('1D-CNN', t1, t2, size_kb(cnn), nparams(cnn)))

ensure_graphs(['chain', 'ctg', 'msg'])
for m in ['chain', 'ctg', 'msg']:
    gm = train_gnn(m, tr, 0, epochs=1)
    t1 = timeit(lambda: [build_graph(a, m, 0) for a in arrs]); gs = [build_graph(a, m, 0) for a in arrs]
    t2 = timeit(lambda: pred_gnn(gm, gs))
    rows.append((f'GNN, {m} graph', t1, t2, size_kb(gm), nparams(gm)))

df = pd.DataFrame([(n, a / N * 1000, b / N * 1000, (a + b) / N * 1000, kb, p) for n, a, b, kb, p in rows],
                  columns=['model', 'prep ms/window', 'predict ms/window', 'total ms/window', 'size KB', 'parameters'])
print(df.round(3).to_string(index=False))
os.makedirs(BASE + '/paper_assets', exist_ok=True)
df.round(3).to_csv(BASE + '/paper_assets/T6_efficiency_cpu.csv', index=False)
