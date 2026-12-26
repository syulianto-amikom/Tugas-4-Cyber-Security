#!/usr/bin/env bash
# Kumpulkan data latih (15 ronde) dan data evasion lambat (3 ronde). Kira-kira 10 menit.
set -e
docker compose up -d --build
sleep 30
mkdir -p data; : > data/fase.txt
T=172.28.0.10
k() { docker compose exec -T klien sh -c "$1" >/dev/null 2>&1 || true; }
a() { docker compose exec -T attacker sh -c "$1" >/dev/null 2>&1 || true; }
SSH="sshpass -p rahasia123 ssh -o StrictHostKeyChecking=no korban@$T uptime"

normal() {
  for i in $(seq 1 $((RANDOM % 6 + 1))); do
    case $((RANDOM % 3)) in
      0) k "curl -s http://$T/ " ;;
      1) k "curl -s http://$T/data.bin" ;;
      2) k "$SSH" ;;
    esac
    sleep $((RANDOM % 2))
  done
}
tandai() { echo "$(date +%s.%N) $1 $2" >> data/fase.txt; }

for r in $(seq 1 15); do
  echo "Ronde latih $r/15"; tandai latih $r
  normal &
  if [ $((r % 2)) = 0 ]; then
    a "nmap -Pn -p 1-$((RANDOM % 400 + 50)) $T"
  else
    a "seq 1 $((RANDOM % 10 + 6)) > /tmp/p; hydra -t 4 -l korban -P /tmp/p ssh://$T"
  fi
  wait; sleep 12
done

for r in 1 2 3; do
  echo "Ronde evasion lambat $r/3"; tandai lambat $r
  normal &
  a "nmap -Pn --scan-delay 3s -p 20-30 $T"
  a "seq 1 4 > /tmp/p; hydra -t 1 -c 8 -l korban -P /tmp/p ssh://$T"
  wait; sleep 12
done
echo "Menunggu Suricata mencatat flow..."; sleep 45
echo "Selesai. Lanjut: docker compose exec ai python train.py"
