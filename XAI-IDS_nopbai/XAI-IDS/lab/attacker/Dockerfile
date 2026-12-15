FROM kalilinux/kali-rolling
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap hydra hping3 slowhttptest sqlmap curl python3 ca-certificates iproute2 procps \
 && rm -rf /var/lib/apt/lists/*
COPY passwords.txt /opt/passwords.txt
