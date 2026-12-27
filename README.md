# Tugas 4 Cyber Security: Deteksi dan Pencegahan Intrusi Berbasis AI

Prototipe lima lapisan di lab Docker terisolasi. PJ065, S2 Informatika PJJ, Universitas Amikom Yogyakarta.

| Lapisan | Komponen | Folder |
| --- | --- | --- |
| 1. Data Collection | Suricata 7.0 | `suricata/` |
| 2. Preprocessing | Stream pipeline Python | `responder/`, `ai/features.py` |
| 3. AI Inference | Random Forest + FastAPI | `ai/` |
| 4. SIEM | Elasticsearch + Kibana 8.15.3 | `siem/` |
| 5. Response | Respons bertingkat + iptables | `responder/` |

## Kebutuhan
Docker dengan Compose, RAM 16 GB (diuji di GitHub Codespaces 4-core).

## Menjalankan dari awal (berurutan)
    bash scripts/uji.sh                        # sensor dan uji blokir
    bash scripts/kumpul.sh                     # kumpulkan data latih (~10 menit)
    docker compose exec ai python train.py     # latih dan evaluasi
    bash scripts/uji_respons.sh                # MTTD dan MTTR (~10 menit)
    bash scripts/siem.sh                       # SIEM + demo serangan

Kibana: buka port 5601, menu Discover, data view "Alert Lab".

## Human-in-the-Loop
    bash scripts/analis.sh lihat
    bash scripts/analis.sh blokir 172.28.0.20
    bash scripts/analis.sh buka 172.28.0.20

## Tuning jendela
`ai/tuning.py` membaca `data/eve_latih.json` dan `data/fase.txt` yang tersimpan:

    docker compose exec ai python tuning.py

Perhatian: `kumpul.sh` menimpa `data/fase.txt`. Setelah menjalankannya, salin
`logs/suricata/eve.json` ke `data/eve_latih.json` sebelum tuning.
`uji_respons.sh` menimpa `data/alerts.jsonl` dan `ai/hasil_respons.json`.

## Hasil
`ai/hasil.json`, `ai/hasil_respons.json`, `ai/hasil_tuning.json`. Trafik dibangkitkan acak, jadi angka ulang bisa berbeda.

## Paper dan video
- Paper: `paper/`
- Video demo: https://youtu.be/g4FUOZvWTcs

## Peringatan
Password lemah dan Elasticsearch tanpa keamanan hanya untuk lab terisolasi.
Jalankan simulasi serangan hanya pada kontainer di lab ini.

Selesai: `docker compose down`
