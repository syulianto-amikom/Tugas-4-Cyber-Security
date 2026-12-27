"""Stream pipeline + SOAR: eve.json -> fitur -> API AI -> respons bertingkat."""
import json, os, subprocess, sys, time, urllib.request
sys.path.insert(0, os.environ.get("AI_DIR", "/ai"))
from features import FEATURES, WINDOW, baca_flow, jendela

EVE = os.environ.get("EVE", "/logs/eve.json")
DATA = os.environ.get("DATA", "/data")
API = os.environ.get("API", "http://172.28.0.40:8000/predict")
T_ESKALASI, T_BLOKIR, TUNGGU, TTL_BLOKIR = 0.5, 0.8, 5, 300

SIEM = os.environ.get("SIEM", "http://172.28.0.50:9200/alerts/_doc")
suricata = []                               # alert Suricata 60 detik terakhir

def ke_siem(a):
    a = {"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **a}
    try:
        urllib.request.urlopen(urllib.request.Request(
            SIEM, json.dumps(a).encode(), {"Content-Type": "application/json"}), timeout=2)
    except Exception as e:
        print("SIEM tidak terjangkau:", e)

def baca_suricata(teks):
    for baris in teks.splitlines():
        try:
            e = json.loads(baris)
        except ValueError:
            continue
        if e.get("event_type") == "alert":
            a = {"sumber": "suricata", "src_ip": e["src_ip"], "signature": e["alert"]["signature"]}
            suricata.append((time.time(), a["src_ip"], a["signature"]))
            ke_siem(a)

def catat(a):
    a.setdefault("sumber", "ai")
    ke_siem(a)
    with open(f"{DATA}/alerts.jsonl", "a") as f:
        f.write(json.dumps(a) + "\n")
    print(json.dumps(a))

def iptables(aksi, ip):
    return subprocess.run(["iptables", aksi, "INPUT", "-s", ip, "-j", "DROP"],
                          capture_output=True).returncode == 0

def skor(x):
    req = urllib.request.Request(API, json.dumps(dict(zip(FEATURES, x))).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=5))

def mitre(flows):
    if len({f["port"] for f in flows}) >= 5:
        return {"id": "T1046", "nama": "Network Service Discovery"}
    if sum(f["port"] == 22 for f in flows) >= 3:
        return {"id": "T1110.001", "nama": "Password Guessing"}
    return None

def whitelist():
    return set(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "whitelist.txt")).read().split())

def proses(src, mulai, flows, x, diblokir):
    r = skor(x)
    s = r["threat_score"]
    alert = {"waktu_deteksi": time.time(), "jendela": mulai, "src_ip": src, "threat_score": s,
             "fitur_utama": r["fitur_utama"], "fitur": dict(zip(FEATURES, x)),
             "mitre": mitre(flows) if s >= T_ESKALASI else None}
    if s < T_ESKALASI:
        alert["tindakan"] = "catat"
    elif src in whitelist():
        alert["tindakan"] = "whitelist_tidak_diblokir"
    elif s < T_BLOKIR:
        alert["tindakan"] = "eskalasi_analis"
    else:
        if not iptables("-C", src):
            alert["tindakan"] = "blokir" if iptables("-I", src) else "blokir_gagal"
            diblokir[src] = time.time()
        else:
            alert["tindakan"] = "sudah_diblokir"
    alert["korelasi_suricata"] = sorted({g for t, ip, g in suricata if ip == src and time.time() - t < 60})
    alert["waktu_respons"] = time.time()
    catat(alert)

def main():
    while not os.path.exists(EVE):
        time.sleep(1)
    mulai_jalan, posisi = time.time(), os.path.getsize(EVE)
    flows, selesai, diblokir = [], {}, {}
    print("responder siap")
    while True:
        if os.path.getsize(EVE) < posisi:
            posisi = 0
        with open(EVE, "rb") as f:
            f.seek(posisi)
            potongan = f.read()
        utuh = potongan[:potongan.rfind(b"\n") + 1]
        posisi += len(utuh)
        if utuh:
            baca_suricata(utuh.decode(errors="ignore"))
            with open("/tmp/baru.json", "wb") as f:
                f.write(utuh)
            flows += [x for x in baca_flow("/tmp/baru.json") if x["start"] >= mulai_jalan]
        now = time.time()
        for src, mulai, g, x in jendela(flows):
            if now >= mulai + WINDOW + TUNGGU and selesai.get((src, mulai)) != len(g):
                try:
                    proses(src, mulai, g, x, diblokir)
                    selesai[(src, mulai)] = len(g)
                except Exception as e:
                    print("gagal:", e)
        flows = [x for x in flows if now - x["start"] < 120]
        for ip, t in list(diblokir.items()):       # rollback otomatis
            if now - t > TTL_BLOKIR:
                iptables("-D", ip); del diblokir[ip]
                catat({"waktu_deteksi": now, "src_ip": ip, "tindakan": "buka_blokir_otomatis"})
        time.sleep(1)

if __name__ == "__main__":
    main()
