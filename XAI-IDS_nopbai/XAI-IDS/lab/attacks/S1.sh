#!/bin/bash
# S1 PortScan against the lab victim only. Connect scans (-sT) so flows close and get labeled
# (SYN -sS half-open flows often stay open past the run window and go unlabeled). $1 = variant
T=10.10.10.20
case "$1" in
  1) nmap -sT -T4 -p 1-3000 $T; nmap -sV -T4 --top-ports 150 $T ;;
  2) nmap -sT -T4 -p 1-3000 $T; nmap -sT -T4 -p 3001-6000 $T ;;
  *) nmap -sT -T4 -p 1-5000 $T ;;
esac
