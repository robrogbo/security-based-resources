# Preliminary check on USTC-TFC2016 (paper Appendix A).  Three stages: parse | baselines | gnn
#   python 01_ustc_flows_and_baselines.py parse      -> BASE/flows_ustc.pkl   (needs /content/ustc/**.pcap, see README)
#   python 01_ustc_flows_and_baselines.py baselines  -> packet-count tree + random forest (random split)
#   python 01_ustc_flows_and_baselines.py gnn        -> chain/CTG GNNs, protocols A and B  (GPU recommended)
# Five benign captures (BitTorrent, Facetime, MySQL, Outlook, Skype) produce no multi-packet flows and drop out.
import os, re, sys, glob, time, pickle, numpy as np
BASE = os.environ.get('CAUSALTAD_BASE', '/content/drive/MyDrive/causaltad')
ROOT = os.environ.get('USTC_ROOT', '/content/ustc')
MAX_PKTS, MIN_PKTS, MAX_FLOWS_PER_FILE, MAX_PACKETS_READ = 32, 6, 3000, 3_000_000
OUT = BASE + '/flows_ustc.pkl'

def parse_pcap(path):
    import dpkt
    flows, n_read = {}, 0
    with open(path, 'rb') as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0); reader = dpkt.pcapng.Reader(f)
        dlt = reader.datalink()
        for ts, buf in reader:
            n_read += 1
            if n_read > MAX_PACKETS_READ:
                break
            if n_read % 200000 == 0 and len(flows) >= MAX_FLOWS_PER_FILE:
                if all(len(v['pk']) >= MAX_PKTS for v in flows.values()):
                    break
            try:
                if dlt == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
                else:
                    ip = dpkt.ip.IP(buf)
                if isinstance(ip, dpkt.ip.IP):
                    proto, length = ip.p, ip.len
                elif isinstance(ip, dpkt.ip6.IP6):
                    proto, length = ip.nxt, ip.plen + 40
                else:
                    continue
                tp = ip.data
                if isinstance(tp, dpkt.tcp.TCP):
                    flags, seq, ack, payload, is_tcp = tp.flags, tp.seq, tp.ack, len(tp.data), 1
                elif isinstance(tp, dpkt.udp.UDP):
                    flags, seq, ack, payload, is_tcp = 0, 0, 0, len(tp.data), 0
                else:
                    continue
                a = (ip.src, tp.sport); b = (ip.dst, tp.dport)
            except Exception:
                continue
            key = (proto,) + tuple(sorted([a, b]))
            if key not in flows:
                if len(flows) >= MAX_FLOWS_PER_FILE:
                    continue
                flows[key] = {'client': a, 't0': ts, 'pk': []}
            fl = flows[key]
            if len(fl['pk']) < MAX_PKTS:
                direction = 1 if a == fl['client'] else -1
                fl['pk'].append([ts - fl['t0'], length, direction, flags, seq, ack, payload, is_tcp])
    out = [np.array(v['pk'], dtype=np.float64) for v in flows.values() if len(v['pk']) >= MIN_PKTS]
    return out, n_read

def stage_parse():
    dataset, t_start = [], time.time()
    for path in sorted(glob.glob(ROOT + '/**/*.pcap', recursive=True)):
        label = 1 if '/Malware/' in path else 0
        cls = re.sub(r'-\d+$', '', os.path.basename(path)[:-5])
        flows, n_read = parse_pcap(path)
        for arr in flows:
            dataset.append({'label': label, 'cls': cls, 'pkts': arr})
        print(f"{cls:16s} {os.path.basename(path):18s} packets read: {n_read:>9,d}  flows kept: {len(flows):>5d}")
    pickle.dump(dataset, open(OUT, 'wb'))
    print(f"\nTotal flows: {len(dataset)} saved to {OUT} ({(time.time()-t_start)/60:.1f} min)")

KEEP = {'FTP', 'Gmail', 'SMB', 'Weibo', 'WorldOfWarcraft', 'Cridex', 'Geodo', 'Htbot', 'Miuref',
        'Neris', 'Nsis-ay', 'Shifu', 'Tinba', 'Virut', 'Zeus'}

def stats(a):
    t, L, d, pay = a[:, 0], a[:, 1], a[:, 2], a[:, 6]
    dt = np.diff(t) if len(t) > 1 else np.array([0.0])
    return [len(a), L.mean(), L.std(), (d > 0).mean(), dt.mean(), dt.std(), pay.sum(), (pay > 0).mean(), t[-1]]

def load():
    ds = pickle.load(open(OUT, 'rb'))
    ds = [d for d in ds if d['cls'] in KEEP]
    X = np.array([stats(d['pkts']) for d in ds]); y = np.array([d['label'] for d in ds])
    cls = np.array([d['cls'] for d in ds])
    return ds, X, y, cls

def stage_baselines():
    from sklearn.model_selection import train_test_split
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.metrics import f1_score, roc_auc_score, accuracy_score
    ds, X, y, cls = load()
    print("flows:", len(ds))
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=cls, random_state=0)
    for name, clf, cols in [("packet count only (depth 2)", DecisionTreeClassifier(max_depth=2), [0]),
                            ("random forest, flow stats", RandomForestClassifier(200, random_state=0, n_jobs=-1), list(range(9)))]:
        clf.fit(Xtr[:, cols], ytr)
        p = clf.predict(Xte[:, cols]); pr = clf.predict_proba(Xte[:, cols])[:, 1]
        print(f"{name:28s} acc {accuracy_score(yte, p):.3f} | F1 {f1_score(yte, p):.3f} | AUC {roc_auc_score(yte, pr):.3f}")
    # unseen-class protocol (Protocol B): train on the other classes, test on these five
    UNSEEN = ['Geodo', 'Shifu', 'Tinba', 'Gmail', 'WorldOfWarcraft']
    un = np.isin(cls, UNSEEN)
    for name, clf, cols in [("[B] packet count only", DecisionTreeClassifier(max_depth=2), [0]),
                            ("[B] random forest, flow stats", RandomForestClassifier(200, random_state=0, n_jobs=-1), list(range(9)))]:
        clf.fit(X[~un][:, cols], y[~un]); p = clf.predict_proba(X[un][:, cols])[:, 1]
        print(f"{name:32s} F1 {f1_score(y[un], p > 0.5):.3f} | AUC {roc_auc_score(y[un], p):.3f}")

def stage_gnn():
    # Chain vs dependency (CTG) GNN, raw timing, 6 epochs, 3 seeds; protocols A (random split) and B (unseen classes).
    import torch, torch.nn as nn, torch.nn.functional as F
    from torch_geometric.data import Data
    from torch_geometric.loader import DataLoader
    from torch_geometric.nn import GINEConv, global_mean_pool, global_max_pool
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import f1_score, roc_auc_score
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    ds, X, y, cls = load()
    FLAG_BITS = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]; MAXP = 32
    def build_graph(arr, mode, label):
        n = len(arr)
        t, length, d, flags, seq, ack, pay, tcp = [arr[:, i] for i in range(8)]
        flags = flags.astype(int)
        x = []
        for i in range(n):
            fb = [1.0 if flags[i] & b else 0.0 for b in FLAG_BITS]
            x.append([np.log1p(length[i]) / 8, d[i], float(pay[i] > 0), np.log1p(pay[i]) / 8, tcp[i], i / MAXP] + fb)
        src, dst, eattr = [], [], []
        def add(i, j, typ):
            dt = np.log1p(max(t[j] - t[i], 0) * 1000)
            one = [0, 0, 0]; one[typ] = 1
            src.append(i); dst.append(j); eattr.append(one + [dt])
        for i in range(n - 1):
            add(i, i + 1, 0)
        if mode == 'ctg':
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
        return Data(x=torch.tensor(x, dtype=torch.float), edge_index=torch.tensor([src, dst], dtype=torch.long),
                    edge_attr=torch.tensor(eattr, dtype=torch.float), y=torch.tensor([label], dtype=torch.long))
    G = {m: [build_graph(d['pkts'], m, d['label']) for d in ds] for m in ['chain', 'ctg']}
    class Net(nn.Module):
        def __init__(s, in_dim=14, e_dim=4, h=64, layers=3):
            super().__init__()
            s.inp = nn.Linear(in_dim, h)
            s.convs = nn.ModuleList([GINEConv(nn.Sequential(nn.Linear(h, h), nn.ReLU(), nn.Linear(h, h)), edge_dim=e_dim) for _ in range(layers)])
            s.bns = nn.ModuleList([nn.BatchNorm1d(h) for _ in range(layers)])
            s.head = nn.Sequential(nn.Linear(2 * h, h), nn.ReLU(), nn.Dropout(0.2), nn.Linear(h, 2))
        def forward(s, b):
            x = s.inp(b.x)
            for c, bn in zip(s.convs, s.bns):
                x = x + F.relu(bn(c(x, b.edge_index, b.edge_attr)))
            return s.head(torch.cat([global_mean_pool(x, b.batch), global_max_pool(x, b.batch)], 1))
    def run(mode, tr_idx, te_idx, seed, epochs=6):
        torch.manual_seed(seed); np.random.seed(seed)
        tr = DataLoader([G[mode][i] for i in tr_idx], batch_size=256, shuffle=True)
        te = DataLoader([G[mode][i] for i in te_idx], batch_size=512)
        m = Net().to(dev); opt = torch.optim.Adam(m.parameters(), 1e-3)
        for ep in range(epochs):
            m.train()
            for b in tr:
                b = b.to(dev); opt.zero_grad(); F.cross_entropy(m(b), b.y).backward(); opt.step()
        m.eval(); P, Y = [], []
        with torch.no_grad():
            for b in te:
                b = b.to(dev); P.append(F.softmax(m(b), 1)[:, 1].cpu()); Y.append(b.y.cpu())
        p = torch.cat(P).numpy(); yv = torch.cat(Y).numpy()
        return f1_score(yv, p > 0.5), roc_auc_score(yv, p)
    allidx = np.arange(len(y))
    A_tr, A_te = train_test_split(allidx, test_size=0.3, stratify=cls, random_state=0)
    UNSEEN = ['Geodo', 'Shifu', 'Tinba', 'Gmail', 'WorldOfWarcraft']
    un = np.isin(cls, UNSEEN); B_tr, B_te = allidx[~un], allidx[un]
    ms = lambda v: f"{np.mean(v):.3f} ± {np.std(v):.3f}"
    for proto, tr_i, te_i in [("A random split", A_tr, A_te), ("B unseen classes", B_tr, B_te)]:
        for mode in ['chain', 'ctg']:
            res = [run(mode, tr_i, te_i, s) for s in range(3)]
            print(f"[{proto}] GNN on {mode:5s}: F1 {ms([r[0] for r in res])} | AUC {ms([r[1] for r in res])}")

if __name__ == '__main__':
    {'parse': stage_parse, 'baselines': stage_baselines, 'gnn': stage_gnn}[sys.argv[1]]()
