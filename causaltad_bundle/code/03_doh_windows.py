# Builds the 32-packet windows. Output: BASE/windows_doh.pkl (48,013 windows) and, with --benign2,
# BASE/windows_benign2.pkl (20,000 windows of the second benign session).
#   python 03_doh_windows.py            # malicious tools + benign session 1  (about 5 min)
#   python 03_doh_windows.py --benign2  # benign session 2 (needs /content/doh/benign2/CloudFlare/2/dump.pcap)
import dpkt, os, re, glob, sys, time, pickle, numpy as np, pandas as pd
BASE = os.environ.get('CAUSALTAD_BASE', '/content/drive/MyDrive/causaltad')
DOH = os.environ.get('DOH_ROOT', '/content/doh')
WIN, MAX_WIN_PER_CONN = 32, 8
MAX_CONN_PKTS = WIN * MAX_WIN_PER_CONN
CAP_PER_CLASS = 20000

def get_ip(buf, dlt):
    if dlt == 1:   return dpkt.ethernet.Ethernet(buf).data
    if dlt == 113: return dpkt.sll.SLL(buf).data
    return dpkt.ip.IP(buf)

def safe_iter(reader):
    """Yield packets, but stop quietly if the file ends mid-packet (the benign capture does)."""
    it = iter(reader)
    while True:
        try: yield next(it)
        except StopIteration: return
        except Exception: return

def read_windows(path, label, cls, group_prefix, srv='', max_packets=None, max_conns=None):
    conns, n_read = {}, 0
    with open(path, 'rb') as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0); reader = dpkt.pcapng.Reader(f)
        dlt = reader.datalink()
        for ts, buf in safe_iter(reader):
            n_read += 1
            if max_packets and n_read > max_packets:
                break
            try:
                ip = get_ip(buf, dlt)
                if not isinstance(ip, dpkt.ip.IP): continue          # IPv4 only
                tp = ip.data
                if not isinstance(tp, dpkt.tcp.TCP): continue        # TCP only
                if tp.sport != 443 and tp.dport != 443: continue     # HTTPS / DoH port
                from_client = (tp.dport == 443)
                key = tuple(sorted([(ip.src, tp.sport), (ip.dst, tp.dport)]))
            except Exception:
                continue
            c = conns.get(key)
            if c is None:
                if max_conns and len(conns) >= max_conns: continue
                c = conns[key] = []
            if len(c) < MAX_CONN_PKTS:
                c.append((ts, ip.len, 1 if from_client else -1, tp.flags, tp.seq, tp.ack, len(tp.data), 1))
    out = []
    for gi, pk in enumerate(conns.values()):
        for w in range(len(pk) // WIN):                              # full windows only
            arr = np.array(pk[w * WIN:(w + 1) * WIN], dtype=np.float64)
            arr[:, 0] -= arr[0, 0]                                   # time relative to window start
            out.append({'label': label, 'cls': cls, 'pkts': arr,
                        'group': f'{group_prefix}#{gi}', 'win': w, 'srv': srv})
    return out, n_read, len(conns)

def cap(windows, seed=0):
    rng = np.random.RandomState(seed); final = []
    for c in sorted({d['cls'] for d in windows}):
        items = [d for d in windows if d['cls'] == c]
        if len(items) > CAP_PER_CLASS:
            items = [items[i] for i in rng.choice(len(items), CAP_PER_CLASS, replace=False)]
        final += items
    return final

if __name__ == '__main__':
    t0 = time.time()
    if '--benign2' in sys.argv:
        w, n, nc = read_windows(DOH + '/benign2/CloudFlare/2/dump.pcap', 0, 'benign', 'benign2', 'cf2', 8_000_000, 100_000)
        print(f"session 2: packets read {n:,d} | connections {nc} | windows {len(w)} ({time.time()-t0:.0f}s)")
        w = cap(w); pickle.dump(w, open(BASE + '/windows_benign2.pkl', 'wb')); print("saved", len(w))
        sys.exit()
    doh = []
    for tool in ['dns2tcp', 'dnscat2', 'iodine']:
        files = sorted(glob.glob(f'{DOH}/{tool}/**/*.pcap', recursive=True))
        n_conn = n_win = 0
        for p in files:
            m = re.search(r'_(doh\d+)_', os.path.basename(p))
            w, n, nc = read_windows(p, 1, tool, os.path.basename(p), m.group(1) if m else 'unk')
            doh += w; n_conn += nc; n_win += len(w)
        print(f"{tool:8s} pcaps: {len(files):4d} | connections: {n_conn:6d} | windows: {n_win:7d}")
    w, n, nc = read_windows(DOH + '/benign/CloudFlare/1/dump.pcap', 0, 'benign', 'benign1', 'cf',
                            max_packets=8_000_000, max_conns=100_000)
    doh += w
    print(f"benign   packets read: {n:,d} | connections: {nc:6d} | windows: {len(w):7d}")
    doh = cap(doh)
    pickle.dump(doh, open(BASE + '/windows_doh.pkl', 'wb'))
    df = pd.DataFrame({'cls': [d['cls'] for d in doh], 'group': [d['group'] for d in doh], 'srv': [d['srv'] for d in doh]})
    print("\nSaved windows:", len(doh))
    print(df.groupby('cls').agg(windows=('group', 'size'), connections=('group', 'nunique'), servers=('srv', 'nunique')))
