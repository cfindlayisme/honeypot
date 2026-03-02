apt update
apt upgrade -y
postqueue -p
postconf -n
journalctl -u postfix --no-pager -n 50
certbot renew --dry-run
df -h
