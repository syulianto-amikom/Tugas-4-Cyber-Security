FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server iptables python3 \
 && mkdir -p /run/sshd /srv/web && useradd -m korban && echo 'korban:rahasia123' | chpasswd \
 && head -c 20000 /dev/urandom > /srv/web/data.bin && echo halo > /srv/web/index.html
CMD ["sh","-c","python3 -m http.server 80 -d /srv/web >/dev/null 2>&1 & exec /usr/sbin/sshd -D -e"]
