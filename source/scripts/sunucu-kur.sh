#!/bin/sh
set -eu
cd "$(dirname "$0")"
install -m 755 obatro-server-linux /usr/local/bin/obatro-server
install -m 644 obatro.service /etc/systemd/system/obatro.service
if [ ! -f /etc/obatro.env ]; then
	(umask 077; echo "OBATRO_KEY=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" > /etc/obatro.env)
fi
# QUIC hızı için UDP tamponlarını büyüt.
printf 'net.core.rmem_max=7500000\nnet.core.wmem_max=7500000\n' > /etc/sysctl.d/99-obatro.conf
sysctl -q -p /etc/sysctl.d/99-obatro.conf || echo "Uyarı: UDP tamponları ayarlanamadı. / Warning: could not set UDP buffers."
systemctl daemon-reload
systemctl enable obatro
systemctl restart obatro
sleep 2
KEY=$(sed -n 's/^OBATRO_KEY=//p' /etc/obatro.env)
FP=$(journalctl -u obatro -n 50 --no-pager | sed -n 's/.*Parmak izi: \([0-9a-f]*\).*/\1/p' | tail -1)
ECH=$(journalctl -u obatro -n 50 --no-pager | sed -n 's/.*ECH (dış ad [^)]*): \([A-Za-z0-9+\/=]*\).*/\1/p' | tail -1)
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
if [ -z "$FP" ]; then
	echo "Parmak izi okunamadı. Kontrol edin: journalctl -u obatro / Could not read the fingerprint. Check: journalctl -u obatro" >&2
	exit 1
fi
echo
echo "Bağlantı kodu (gizli tutun, panele yapıştırın): / Connection code (keep it secret, paste it into the panel):"
echo "obatro://$KEY@${IP:-SUNUCU_IP}:443#$FP${ECH:+?ech=$ECH}"
echo
echo "Koddaki IP sunucunun dış IP'si değilse (10.x, 172.x, 192.168.x) panelde düzeltin. / If the IP in the code is not the server's public IP (10.x, 172.x, 192.168.x), fix it in the panel."
echo "Güvenlik duvarında TCP ve UDP 443'ü açın. / Open TCP and UDP 443 in the firewall."
