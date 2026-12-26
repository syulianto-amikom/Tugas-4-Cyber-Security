#!/usr/bin/env bash
# Uji asap: jalankan dari folder utama proyek
set -e
docker compose up -d --build
echo "Menunggu Suricata siap..."; sleep 30

echo "== 1. Port scan =="
docker compose exec -T attacker nmap -Pn -p 1-200 172.28.0.10

echo "== 2. Brute force SSH =="
docker compose exec -T attacker sh -c 'printf "a\nb\nc\nd\ne\nf\ng\nh\n" > /tmp/p; hydra -t 4 -l korban -P /tmp/p ssh://172.28.0.10' || true
sleep 5

echo "== 3. Alert Suricata =="
grep '"event_type":"alert"' logs/suricata/eve.json | grep -o '"signature":"[^"]*"' | sort | uniq -c || echo "BELUM ADA ALERT"

echo "== 4. Uji blokir =="
docker compose exec -T target iptables -I INPUT -s 172.28.0.20 -j DROP
if docker compose exec -T attacker timeout 5 ssh-keyscan 172.28.0.10 2>/dev/null | grep -q ssh; then
  echo "GAGAL: penyerang masih bisa masuk"
else
  echo "BERHASIL: penyerang terblokir"
fi
docker compose exec -T target iptables -D INPUT -s 172.28.0.20 -j DROP
