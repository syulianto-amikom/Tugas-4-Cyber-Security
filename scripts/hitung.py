import json
alerts = [json.loads(l) for l in open("data/alerts.jsonl")]
serangan = [(float(t), j) for t, j in (l.split() for l in open("data/serangan.txt"))]
hasil = {}
for t0, jenis in serangan:
    h = hasil.setdefault(jenis, {"percobaan": 0, "terdeteksi": 0, "diblokir": 0, "mttd": [], "mttr": []})
    h["percobaan"] += 1
    c = [a for a in alerts if a["src_ip"] == "172.28.0.20" and a.get("threat_score", 0) >= 0.5
         and t0 - 10 < a["jendela"] < t0 + 35]
    if c:
        h["terdeteksi"] += 1
        h["mttd"].append(c[0]["waktu_deteksi"] - t0)
        b = [a for a in c if a["tindakan"] == "blokir"]
        if b:
            h["diblokir"] += 1
            h["mttr"].append(b[0]["waktu_respons"] - b[0]["waktu_deteksi"])
for h in hasil.values():
    for k in ("mttd", "mttr"):
        h[k] = round(sum(h[k]) / len(h[k]), 3) if h[k] else None
normal = [a for a in alerts if a["src_ip"] == "172.28.0.30"]
hasil["baseline_klien_normal"] = {"jendela": len(normal),
    "salah_tuduh": sum(a["threat_score"] >= 0.5 for a in normal)}
json.dump(hasil, open("ai/hasil_respons.json", "w"), indent=2)
print(json.dumps(hasil, indent=2))
