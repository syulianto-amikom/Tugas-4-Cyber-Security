#!/usr/bin/env bash
# Human-in-the-Loop:  analis.sh lihat | blokir IP | buka IP
case "$1" in
  lihat)  grep eskalasi_analis data/alerts.jsonl || echo "tidak ada eskalasi" ;;
  blokir) docker compose exec -T responder iptables -I INPUT -s "$2" -j DROP && echo "diblokir $2" ;;
  buka)   docker compose exec -T responder iptables -D INPUT -s "$2" -j DROP && echo "dibuka $2" ;;
  *) echo "pakai: analis.sh lihat | blokir IP | buka IP" ;;
esac
