FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server vsftpd && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /var/run/vsftpd/empty \
 && useradd -m -s /bin/bash admin && echo 'admin:sunshine1' | chpasswd \
 && useradd -m -s /bin/bash alice && echo 'alice:Al1ce-Lab-2026' | chpasswd \
 && for i in 1 2 3; do head -c $((i*200000)) /dev/urandom > /home/alice/report$i.bin; done \
 && cp /home/alice/report*.bin /home/admin/ && chown -R alice /home/alice && chown -R admin /home/admin \
 && ssh-keygen -A
COPY vsftpd.conf /etc/vsftpd.conf
CMD bash -c "ssh-keygen -A; /usr/sbin/sshd; exec /usr/sbin/vsftpd /etc/vsftpd.conf"
