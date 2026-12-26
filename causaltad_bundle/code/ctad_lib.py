# Shared library: graph construction, models, baselines, splits, metrics, perturbations,
# robustness experiment. Transcribed from the Colab cell that wrote ctad_lib.py to Drive.
# Two small changes vs. the Colab version:
#   (1) BASE can be set with the environment variable CAUSALTAD_BASE
#   (2) the GPU assertion is skipped when CTAD_REQUIRE_GPU=0 (used for the CPU experiments)
import os, pickle, time, numpy as np, pandas as pd, torch, torch.nn as nn, torch.nn.functional as F
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader
from torch_geometric.nn import GINEConv, global_mean_pool, global_max_pool
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score, f1_score

dev = 'cuda' if torch.cuda.is_available() else 'cpu'
if os.environ.get('CTAD_REQUIRE_GPU', '1') == '1':
    assert dev == 'cuda', "No GPU: set CTAD_REQUIRE_GPU=0 to run on the CPU (slower)"
BASE = os.environ.get('CAUSALTAD_BASE', '/content/drive/MyDrive/causaltad')
doh = pickle.load(open(BASE + '/windows_doh.pkl', 'rb'))
y   = np.array([d['label'] for d in doh])
cls = np.array([d['cls'] for d in doh])
grp = np.array([d['group'] for d in doh])
print("device:", dev, "| windows:", len(doh))
WIN, MAXP = 32, 32
FLAG_BITS = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]

# ---------------- graphs ----------------
def tfeat(gap_s, q):
    ms = max(gap_s, 0.0) * 1000.0
    return float(np.floor(np.log10(ms + 1.0))) / 3.0 if q else float(np.log1p(ms))

def build_msg_graph(arr, label):
    t, L, d, flags, seq, ack, pay, tcp = [arr[:, i] for i in range(8)]
    msgs = []                                    # [dir, bytes, npkts, t_start, t_end]
    for i in range(len(arr)):
        if pay[i] <= 0:
            continue                             # pure ACK / control packets are ignored
        if msgs and msgs[-1][0] == d[i]:
            m = msgs[-1]; m[1] += pay[i]; m[2] += 1; m[4] = t[i]
        else:
            msgs.append([d[i], pay[i], 1, t[i], t[i]])
    if not msgs:
        msgs = [[1.0, 0.0, 0, 0.0, 0.0]]
    x = [[m[0], np.floor(np.log2(m[1] + 1)) / 12, np.log1p(m[2]) / 3, k / 16] for k, m in enumerate(msgs)]
    src, dst, ea = [], [], []
    for k in range(len(msgs)):
        for step, typ in ((1, 0), (2, 1)):
            if k + step < len(msgs):
                one = [0.0, 0.0]; one[typ] = 1.0
                src.append(k); dst.append(k + step)
                ea.append(one + [tfeat(msgs[k + step][3] - msgs[k][4], True)])
    ei = torch.tensor([src, dst], dtype=torch.long) if src else torch.zeros((2, 0), dtype=torch.long)
    eat = torch.tensor(ea, dtype=torch.float) if ea else torch.zeros((0, 3))
    return Data(x=torch.tensor(x, dtype=torch.float), edge_index=ei, edge_attr=eat,
                y=torch.tensor([label], dtype=torch.long))

def build_graph(arr, mode, label):
    q = mode.endswith('_q'); base = mode.replace('_q', '')
    if base == 'msg':
        return build_msg_graph(arr, label)
    n = len(arr)
    t, length, d, flags, seq, ack, pay, tcp = [arr[:, i] for i in range(8)]
    flags = flags.astype(int)
    x = []
    for i in range(n):
        fb = [1.0 if flags[i] & b else 0.0 for b in FLAG_BITS]
        x.append([np.log1p(length[i]) / 8, d[i], float(pay[i] > 0),
                  np.log1p(pay[i]) / 8, tcp[i], i / MAXP] + fb)
    src, dst, ea = [], [], []
    def add(i, j, typ):
        one = [0, 0, 0]; one[typ] = 1
        src.append(i); dst.append(j); ea.append(one + [tfeat(t[j] - t[i], q)])
    for i in range(n - 1):
        add(i, i + 1, 0)
    if base == 'ctg':
        last_pay = None
        for j in range(n):
            if tcp[j] == 1 and (flags[j] & 0x10):
                for i in range(j - 1, -1, -1):
                    if d[i] != d[j] and tcp[i] == 1:
                        consumed = int(pay[i]) + (1 if flags[i] & 0x03 else 0)
                        if consumed > 0 and ((int(seq[i]) + consumed) & 0xFFFFFFFF) == int(ack[j]):
                            add(i, j, 1); break
            if pay[j] > 0:
                if last_pay is not None and d[last_pay] != d[j]:
                    add(last_pay, j, 2)
                last_pay = j
    return Data(x=torch.tensor(x, dtype=torch.float),
                edge_index=torch.tensor([src, dst], dtype=torch.long),
                edge_attr=torch.tensor(ea, dtype=torch.float),
                y=torch.tensor([label], dtype=torch.long))

G = {}
def ensure_graphs(modes):
    for m in modes:
        if m not in G:
            t0 = time.time()
            G[m] = [build_graph(d['pkts'], m, d['label']) for d in doh]
            print(f"graphs '{m}' built in {time.time()-t0:.0f}s | avg nodes {np.mean([g.x.shape[0] for g in G[m]]):.1f} "
                  f"| avg edges {np.mean([g.edge_index.shape[1] for g in G[m]]):.1f}")

class Net(nn.Module):
    def __init__(s, in_dim, e_dim, h=64, layers=3):
        super().__init__()
        s.inp = nn.Linear(in_dim, h)
        s.convs = nn.ModuleList([GINEConv(nn.Sequential(nn.Linear(h, h), nn.ReLU(), nn.Linear(h, h)),
                                          edge_dim=e_dim) for _ in range(layers)])
        s.bns = nn.ModuleList([nn.BatchNorm1d(h) for _ in range(layers)])
        s.head = nn.Sequential(nn.Linear(2 * h, h), nn.ReLU(), nn.Dropout(0.2), nn.Linear(h, 2))
    def forward(s, b):
        x = s.inp(b.x)
        for c, bn in zip(s.convs, s.bns):
            x = x + F.relu(bn(c(x, b.edge_index, b.edge_attr)))
        z = torch.cat([global_mean_pool(x, b.batch), global_max_pool(x, b.batch)], 1)
        return s.head(z)

def train_gnn(mode, tr_idx, seed, epochs=6):
    torch.manual_seed(seed); np.random.seed(seed)
    tr = DataLoader([G[mode][i] for i in tr_idx], batch_size=256, shuffle=True)
    m = Net(G[mode][0].x.shape[1], G[mode][0].edge_attr.shape[1]).to(dev)
    opt = torch.optim.Adam(m.parameters(), 1e-3)
    for ep in range(epochs):
        m.train()
        for b in tr:
            b = b.to(dev); opt.zero_grad()
            F.cross_entropy(m(b), b.y).backward(); opt.step()
    return m

def pred_gnn(m, graphs):
    m.eval(); P = []
    with torch.no_grad():
        for b in DataLoader(graphs, batch_size=512):
            P.append(F.softmax(m(b.to(dev)), 1)[:, 1].cpu())
    return torch.cat(P).numpy()

# ---------------- flow statistics + CNN baselines ----------------
def stats(a):
    t, L, d, pay = a[:, 0], a[:, 1], a[:, 2], a[:, 6]
    dt = np.diff(t); up = d > 0
    return [L.mean(), L.std(), up.mean(), dt.mean(), dt.std(), t[-1], pay.sum(),
            (pay > 0).mean(), L[up].mean() if up.any() else 0, L[~up].mean() if (~up).any() else 0]
X = np.array([stats(d['pkts']) for d in doh])

def seq_feat(a):
    t, L, d, flags, seq, ack, pay, tcp = [a[:, i] for i in range(8)]
    fb = np.array([[1.0 if int(f) & b else 0.0 for b in FLAG_BITS] for f in flags])
    dt = np.r_[0.0, np.diff(t)]
    base = np.stack([np.log1p(L) / 8, d, (pay > 0).astype(float), np.log1p(pay) / 8, tcp,
                     np.arange(len(a)) / MAXP, np.log1p(np.maximum(dt, 0) * 1000)], 1)
    return np.concatenate([base, fb], 1).astype(np.float32)

class CNN(nn.Module):
    def __init__(s, in_dim=15, h=64):
        super().__init__()
        s.net = nn.Sequential(nn.Conv1d(in_dim, h, 3, padding=1), nn.ReLU(), nn.BatchNorm1d(h),
                              nn.Conv1d(h, h, 3, padding=1), nn.ReLU(), nn.BatchNorm1d(h),
                              nn.Conv1d(h, h, 3, padding=1), nn.ReLU())
        s.head = nn.Sequential(nn.Linear(2 * h, h), nn.ReLU(), nn.Dropout(0.2), nn.Linear(h, 2))
    def forward(s, x):
        z = s.net(x.transpose(1, 2))
        return s.head(torch.cat([z.mean(2), z.max(2).values], 1))

def train_cnn(Xs, ys, seed, epochs=6):
    torch.manual_seed(seed)
    m = CNN().to(dev); opt = torch.optim.Adam(m.parameters(), 1e-3)
    Xt, yt = torch.tensor(Xs), torch.tensor(ys)
    for ep in range(epochs):
        m.train(); perm = torch.randperm(len(Xt))
        for i in range(0, len(Xt), 256):
            idx = perm[i:i + 256]
            opt.zero_grad()
            F.cross_entropy(m(Xt[idx].to(dev)), yt[idx].to(dev)).backward(); opt.step()
    return m

def pred_cnn(m, Xs):
    m.eval(); out = []
    with torch.no_grad():
        for i in range(0, len(Xs), 1024):
            out.append(F.softmax(m(torch.tensor(Xs[i:i + 1024]).to(dev)), 1)[:, 1].cpu())
    return torch.cat(out).numpy()

# ---------------- splits and metrics ----------------
def split_groups(idx, frac_train, seed):
    g = np.unique(grp[idx]); rs = np.random.RandomState(seed); rs.shuffle(g)
    tr_g = set(g[:int(len(g) * frac_train)])
    mask = np.array([grp[i] in tr_g for i in idx])
    return idx[mask], idx[~mask]
ALL = np.arange(len(doh))
def split_B(tool):
    def f(seed):
        ben_tr, ben_te = split_groups(ALL[cls == 'benign'], 0.7, seed)
        other = ALL[(y == 1) & (cls != tool)]
        return np.concatenate([other, ben_tr]), np.concatenate([ALL[cls == tool], ben_te])
    return f

def metrics(p, yt, seed, K=20):
    auc = roc_auc_score(yt, p)
    f1_fixed = f1_score(yt, p > 0.5)
    rs = np.random.RandomState(seed)
    pos, neg = np.where(yt == 1)[0], np.where(yt == 0)[0]
    sup = np.concatenate([rs.choice(pos, K, replace=False), rs.choice(neg, K, replace=False)])
    best = max(np.unique(p[sup]), key=lambda t: f1_score(yt[sup], p[sup] >= t))
    rest = np.setdiff1d(np.arange(len(yt)), sup)
    return auc, f1_fixed, f1_score(yt[rest], p[rest] >= best)

# ---------------- obfuscation (TEST windows only) ----------------
def p_clean(a, rng): return a

def p_pad(a, rng, maxpad=128):
    n = len(a); d = a[:, 2].astype(int)
    pad = np.where(a[:, 6] > 0, rng.randint(0, maxpad + 1, size=n), 0).astype(float)
    pad = np.minimum(pad, np.maximum(1500 - a[:, 1], 0))
    out = a.copy()
    out[:, 1] += pad; out[:, 6] += pad
    cum = {1: np.cumsum(np.where(d == 1, pad, 0.0)), -1: np.cumsum(np.where(d == -1, pad, 0.0))}
    for j in range(n):
        dd = d[j]; o = -dd
        out[j, 4] = (a[j, 4] + cum[dd][j] - pad[j]) % 2**32
        shift = None
        for i in range(j - 1, -1, -1):
            if d[i] == o:
                consumed = a[i, 6] + (1 if int(a[i, 3]) & 0x03 else 0)
                if consumed > 0 and (int(a[i, 4]) + int(consumed)) % 2**32 == int(a[j, 5]):
                    shift = cum[o][i]; break
        if shift is None:
            shift = cum[o][j]
        out[j, 5] = (a[j, 5] + shift) % 2**32
    return out

def p_jitter(a, rng):
    out = a.copy()
    dt = np.diff(a[:, 0])
    dt2 = dt * np.exp(rng.normal(0, 0.5, size=len(dt))) + np.abs(rng.normal(0, 0.005, size=len(dt)))
    out[1:, 0] = np.cumsum(dt2)
    return out

def p_inject(a, rng, k=4):
    a = a.copy()
    for _ in range(k):
        n = len(a)
        pos = int(rng.randint(1, n))
        dd = 1 if rng.rand() < 0.5 else -1
        prev = np.where(a[:pos, 2] == dd)[0]
        if len(prev) == 0:
            continue
        i = prev[-1]
        q = float(rng.randint(20, 201))
        consumed = a[i, 6] + (1 if (int(a[i, 3]) & 0x03) else 0)
        rseq = (a[i, 4] + consumed) % 2**32
        row = np.array([(a[pos - 1, 0] + a[pos, 0]) / 2, q + 52, dd, 0x18, rseq, a[i, 5], q, 1.0])
        for kk in range(pos, n):
            if a[kk, 2] == dd:
                a[kk, 4] = (a[kk, 4] + q) % 2**32
            elif 0 < (int(a[kk, 5]) - int(rseq)) % 2**32 < 2**31:
                a[kk, 5] = (a[kk, 5] + q) % 2**32
        a = np.insert(a, pos, row, axis=0)
    return a[:WIN]

PERTS = {'clean': p_clean, 'padding': p_pad, 'jitter': p_jitter, 'injection': p_inject,
         'all three': lambda a, r: p_jitter(p_pad(p_inject(a, r), r), r)}

# ---------------- the experiment ----------------
def run_robustness(gnn_modes, tag, seeds=(0, 1, 2), n_eval=6000, tools=('dns2tcp', 'dnscat2', 'iodine')):
    ensure_graphs(gnn_modes)
    methods = ['RF', 'CNN1D'] + list(gnn_modes)
    res = {t: {m: {p: [] for p in PERTS} for m in methods} for t in tools}
    t0 = time.time()
    for tool in tools:
        mk = split_B(tool)
        for s in seeds:
            tr, te = mk(s)
            te = np.random.RandomState(100 + s).choice(te, min(n_eval, len(te)), replace=False)
            yt = y[te]
            rf  = RandomForestClassifier(200, random_state=s, n_jobs=-1).fit(X[tr], y[tr])
            cnn = train_cnn(np.stack([seq_feat(doh[i]['pkts']) for i in tr]), y[tr], s)
            gm = {m: train_gnn(m, tr, s) for m in gnn_modes}
            for pname, pf in PERTS.items():
                r = np.random.RandomState(1000 + 7 * s)
                arrs = [pf(doh[i]['pkts'], r) for i in te]
                preds = {'RF': rf.predict_proba(np.array([stats(a) for a in arrs]))[:, 1],
                         'CNN1D': pred_cnn(cnn, np.stack([seq_feat(a) for a in arrs]))}
                for m in gnn_modes:
                    preds[m] = pred_gnn(gm[m], [build_graph(a, m, 0) for a in arrs])
                for name, p in preds.items():
                    res[tool][name][pname].append(metrics(p, yt, s))
            print(f"done: unseen {tool}, seed {s}   ({(time.time() - t0) / 60:.1f} min)")
    pickle.dump(res, open(BASE + f'/robustness_{tag}.pkl', 'wb'))

    def show(idx, label):
        print("\n" + "=" * 70 + f"\n{label}")
        avg = {m: {p: [] for p in PERTS} for m in methods}
        for tool in tools:
            rows = {}
            for m in methods:
                rows[m] = {}
                for p in PERTS:
                    v = np.array(res[tool][m][p])[:, idx]
                    rows[m][p] = f"{v.mean():.3f}±{v.std():.3f}"
                    avg[m][p].append(v.mean())
            print(f"\nunseen tool = {tool}")
            print(pd.DataFrame(rows).T.to_string())
        print("\nAVERAGE over the unseen-tool folds")
        print(pd.DataFrame({m: {p: f"{np.mean(avg[m][p]):.3f}" for p in PERTS} for m in methods}).T.to_string())
        return avg
    avg = show(0, "AUC (higher is better)")
    print("\n" + "=" * 70 + "\nAUC DROP vs clean (smaller = more robust), averaged over folds")
    print(pd.DataFrame({m: {p: f"{np.mean(avg[m]['clean']) - np.mean(avg[m][p]):+.3f}"
                            for p in PERTS if p != 'clean'} for m in methods}).T.to_string())
    show(2, "F1 with threshold set from 20+20 labeled examples")
    return res
