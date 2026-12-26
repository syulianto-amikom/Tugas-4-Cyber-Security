"""Ubah event 'flow' Suricata menjadi fitur per IP sumber per jendela 10 detik."""
import json
from collections import defaultdict
from datetime import datetime

WINDOW = 10
FEATURES = ["n_flows", "n_dst_ports", "rasio_port22", "rata_pkts_kirim",
            "rata_pkts_balas", "rata_bytes_kirim", "rata_durasi"]

def waktu(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()

def baca_flow(path, target="172.28.0.10"):
    with open(path) as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("event_type") != "flow" or e.get("proto") != "TCP" or e.get("dest_ip") != target:
                continue
            fl = e["flow"]
            start = waktu(fl["start"])
            yield {"src": e["src_ip"], "port": e["dest_port"], "start": start,
                   "durasi": waktu(fl["end"]) - start,
                   "pk": fl["pkts_toserver"], "pb": fl["pkts_toclient"], "bk": fl["bytes_toserver"]}

def jendela(flows):
    grup = defaultdict(list)
    for f in flows:
        grup[(f["src"], int(f["start"] // WINDOW))].append(f)
    for (src, w), g in grup.items():
        n = len(g)
        rata = lambda k: sum(x[k] for x in g) / n
        yield src, w * WINDOW, g, [n, len({x["port"] for x in g}), sum(x["port"] == 22 for x in g) / n,
                                   rata("pk"), rata("pb"), rata("bk"), rata("durasi")]
