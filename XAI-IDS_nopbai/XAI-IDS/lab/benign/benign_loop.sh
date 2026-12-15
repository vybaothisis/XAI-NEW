#!/bin/bash
# S0 / background: normal client behaviour against máy A (web browsing, valid SSH + FTP use).
# Includes benign look-alikes of the attacks (DVWA login and form use, an occasional mistyped
# password, big transfers) so the model must learn attack behaviour, not "any login / any form".
V=10.10.10.20
PAGES=(/login.php /index.php /about.php /instructions.php /dvwa/css/main.css /dvwa/images/logo.png /favicon.ico /robots.txt)
UA="Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"
J=/tmp/benign.cookies

dvwa_session() {   # legitimate login, then a few ordinary form submissions
  rm -f $J
  tok=$(curl -s -A "$UA" -c $J -b $J http://$V/login.php | grep -oP "user_token' value='\K[0-9a-f]+")
  curl -s -A "$UA" -c $J -b $J -o /dev/null -d "username=admin&password=password&Login=Login&user_token=$tok" http://$V/login.php
  for i in $(seq 1 $((RANDOM % 4 + 1))); do
    case $((RANDOM % 4)) in
      0) curl -s -A "$UA" -b $J -o /dev/null "http://$V/vulnerabilities/sqli/?id=$((RANDOM % 5 + 1))&Submit=Submit" ;;
      1) curl -s -A "$UA" -b $J -o /dev/null -G --data-urlencode "name=$(shuf -n1 -e alice bob 'Mary Ann' "O'Neil")" "http://$V/vulnerabilities/xss_r/" ;;
      2) curl -s -A "$UA" -b $J -o /dev/null -d "txtName=guest$RANDOM&mtxMessage=Thanks, see you on Monday!&btnSign=Sign+Guestbook" "http://$V/vulnerabilities/xss_s/" ;;
      3) curl -s -A "$UA" -b $J -o /dev/null "http://$V/vulnerabilities/brute/?username=admin&password=password&Login=Login" ;;
    esac
    sleep 0.$((RANDOM % 9))
  done
}

while true; do
  case $((RANDOM % 10)) in
    0|1|2) for i in $(seq 1 $((RANDOM % 4 + 1))); do
             curl -s -o /dev/null -A "$UA" "http://$V${PAGES[$((RANDOM % ${#PAGES[@]}))]}"
             sleep 0.$((RANDOM % 9)); done ;;
    3) sshpass -p 'Al1ce-Lab-2026' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
         alice@$V "uptime; ls -la; df -h | head -3" > /dev/null ;;
    4) curl -s -o /dev/null "ftp://alice:Al1ce-Lab-2026@$V/report$((RANDOM % 3 + 1)).bin" ;;
    5) head -c $((RANDOM * 10)) /dev/urandom > /tmp/up.bin
       curl -s -T /tmp/up.bin "ftp://alice:Al1ce-Lab-2026@$V/upload_$RANDOM.bin" ;;
    6|7) dvwa_session ;;
    8) # a user mistypes the password once or twice, then gets it right
       for pw in Alice-Lab-2026 al1ce-lab-2026; do
         [ $((RANDOM % 2)) -eq 0 ] && sshpass -p "$pw" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o NumberOfPasswordPrompts=1 alice@$V true 2>/dev/null
       done
       sshpass -p 'Al1ce-Lab-2026' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR alice@$V true
       curl -s -o /dev/null "ftp://alice:wrongpass@$V/" ; curl -s -o /dev/null "ftp://alice:Al1ce-Lab-2026@$V/" ;;
    9) for f in 1 2 3; do curl -s -o /dev/null "ftp://alice:Al1ce-Lab-2026@$V/report$f.bin"; done ;;   # bulk download
  esac
  sleep $((RANDOM % 5 + 1))
done
