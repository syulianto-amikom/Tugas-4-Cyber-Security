#!/usr/bin/env bash
# Baseline 1 menit + 5x port scan + 5x brute force, hitung MTTD dan MTTR
set -e
docker compose up -d --build
sleep 40
T=172.28.0.10
k() { docker compose exec -T klien sh -c "$1" >/dev/null 2>&1 || true; }
a() { docker compose exec -T attacker sh -c "$1" >/dev/null 2>&1 || true; }
x() { docker compose exec -T responder sh -c "$1"; }
x ': > /data/alerts.jsonl; iptables -F INPUT'
: > /tmp/serangan.txt

echo "Baseline..."
for i in $(seq 1 12); do k "curl -s http://$T/"; k "sshpass -p rahasia123 ssh -o StrictHostKeyChecking=no korban@$T uptime"; sleep 4; done
sleep 30
for i in $(seq 1 10); do
  if [ $i -le 5 ]; then jenis=portscan; cmd="nmap -Pn -p 1-300 $T"
  else jenis=bruteforce; cmd="seq 1 12 > /tmp/p; timeout 60 hydra -t 4 -l korban -P /tmp/p ssh://$T"; fi
  echo "Percobaan $i/10: $jenis"
  x 'iptables -F INPUT'
  echo "$(date +%s.%N) $jenis" >> /tmp/serangan.txt
  a "$cmd"
  sleep 40
done
x 'iptables -F INPUT'
cp /tmp/serangan.txt data/serangan.txt 2>/dev/null || sudo cp /tmp/serangan.txt data/serangan.txt
python3 scripts/hitung.py
