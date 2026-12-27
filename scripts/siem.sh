#!/usr/bin/env bash
# Nyalakan SIEM, siapkan indeks + data view, lalu jalankan demo serangan
set -e
docker compose up -d --build
docker compose restart responder
echo "Menunggu Elasticsearch dan Kibana (1-3 menit)..."
until curl -s localhost:5601/api/status | grep -q '"level":"available"'; do sleep 5; done
docker compose exec -T ai python -c '
import json,urllib.request as u
m={"mappings":{"properties":{"@timestamp":{"type":"date"},"sumber":{"type":"keyword"},"src_ip":{"type":"ip"},
"tindakan":{"type":"keyword"},"threat_score":{"type":"float"},"signature":{"type":"keyword"},
"korelasi_suricata":{"type":"keyword"},"mitre":{"properties":{"id":{"type":"keyword"},"nama":{"type":"keyword"}}}}}}
try: u.urlopen(u.Request("http://172.28.0.50:9200/alerts",json.dumps(m).encode(),{"Content-Type":"application/json"},method="PUT")); print("indeks dibuat")
except Exception as e: print("indeks sudah ada",e)'
curl -s -X POST localhost:5601/api/data_views/data_view -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"data_view":{"title":"alerts","name":"Alert Lab","timeFieldName":"@timestamp"},"override":true}' >/dev/null
sleep 10
T=172.28.0.10
k() { docker compose exec -T klien sh -c "$1" >/dev/null 2>&1 || true; }
a() { docker compose exec -T attacker sh -c "$1" >/dev/null 2>&1 || true; }
x() { docker compose exec -T responder iptables -F INPUT; }
x; echo "Trafik normal"; for i in 1 2 3 4; do k "curl -s http://$T/"; sleep 4; done
sleep 20
echo "Port scan"; a "nmap -Pn -p 1-300 $T"; sleep 30; x
echo "Brute force"; a "seq 1 12 > /tmp/p; timeout 60 hydra -t 4 -l korban -P /tmp/p ssh://$T"; sleep 30; x
echo "Selesai. Buka tab Ports, port 5601, lalu menu Discover."
