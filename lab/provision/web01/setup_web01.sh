#!/usr/bin/env bash
# Phase 4: web01 = SSH + Apache + DVWA (native, so Apache logs land in /var/log/apache2)
# + rsyslog (so /var/log/auth.log exists) + Wazuh agent. Safe to re-run.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# Lab passwords from lab/.env (git-ignored)
set -a; . <(tr -d '\r' < /vagrant/.env); set +a
WAZUH_MANAGER_IP=192.168.60.10

# Same disk fix as wazuh: give / the whole disk
if vgs --noheadings -o vg_free --units g ubuntu-vg 2>/dev/null | awk '{exit !($1+0 > 1)}'; then
  lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
fi

apt-get update -q
apt-get install -y -q rsyslog openssh-server apache2 mariadb-server mariadb-client \
  php php-mysqli php-gd libapache2-mod-php git curl gnupg
systemctl enable --now rsyslog

# --- SSH: password login ONLY for the throwaway labuser ---
id labuser >/dev/null 2>&1 || useradd -m -s /bin/bash labuser
echo "labuser:${LABUSER_PASSWORD}" | chpasswd
cat > /etc/ssh/sshd_config.d/50-minisoc-lab.conf <<'EOF'
# MiniSOC lab: everyone uses keys, except the deliberately weak labuser
PasswordAuthentication no
KbdInteractiveAuthentication no
Match User labuser
    PasswordAuthentication yes
EOF
sshd -t && systemctl restart ssh
[ -f /var/log/auth.log ] && echo "[web01] /var/log/auth.log present"

# --- DVWA (deliberately vulnerable; reachable only on the isolated lab network) ---
if [ ! -d /var/www/html/dvwa ]; then
  git clone -q --depth 1 https://github.com/digininja/DVWA.git /var/www/html/dvwa
fi
cd /var/www/html/dvwa
DB_PW="dvwa-lab-only"
if [ ! -f config/config.inc.php ]; then
  cp config/config.inc.php.dist config/config.inc.php
fi
sed -i -E "s/^(\\\$_DVWA\[ 'db_password' \] *= *).*/\1getenv('DB_PASSWORD') ?: '${DB_PW}';/" config/config.inc.php
sed -i -E "s/^(\\\$_DVWA\[ 'default_security_level' \] *= *).*/\1getenv('DEFAULT_SECURITY_LEVEL') ?: 'low';/" config/config.inc.php
chown -R www-data:www-data hackable/uploads config
mysql -e "CREATE DATABASE IF NOT EXISTS dvwa;
          CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY '${DB_PW}';
          GRANT ALL ON dvwa.* TO 'dvwa'@'localhost'; FLUSH PRIVILEGES;"
PHPINI=$(ls /etc/php/*/apache2/php.ini | head -1)
sed -i 's/^allow_url_include = .*/allow_url_include = On/' "$PHPINI"   # DVWA file-inclusion lab
systemctl restart apache2

# Create DVWA's tables (same as clicking "Create / Reset Database" on setup.php)
if ! mysql -N -e "SELECT 1 FROM dvwa.users LIMIT 1" >/dev/null 2>&1; then
  J=$(mktemp)
  TOKEN=$(curl -s -c "$J" http://127.0.0.1/dvwa/setup.php | grep -oP "user_token' value='\K[0-9a-f]+")
  curl -s -b "$J" -c "$J" -o /dev/null -d "create_db=Create+%2F+Reset+Database&user_token=${TOKEN}" \
    http://127.0.0.1/dvwa/setup.php
  rm -f "$J"
fi
mysql -N -e "SELECT COUNT(*) FROM dvwa.users" | sed 's/^/[web01] DVWA users table rows: /'
# Clear the setup traffic so the first lines in access.log are the real attacks
: > /var/log/apache2/access.log

# --- Wazuh agent (official apt repo), with the Apache access log ---
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring \
    --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update -q
  WAZUH_MANAGER="$WAZUH_MANAGER_IP" WAZUH_AGENT_NAME="web01" apt-get install -y -q wazuh-agent=4.14.11-1
  sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list   # no surprise upgrades
fi
CONF=/var/ossec/etc/ossec.conf
if ! grep -q '/var/log/apache2/access.log' "$CONF"; then
  # Wazuh accepts several <ossec_config> blocks; append one rather than editing the default
  cat >> "$CONF" <<'EOF'

<ossec_config>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/access.log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/error.log</location>
  </localfile>
</ossec_config>
EOF
fi
systemctl daemon-reload
systemctl enable --now wazuh-agent
systemctl restart wazuh-agent
echo "[web01] wazuh-agent $(systemctl is-active wazuh-agent); DVWA: http://192.168.60.40/dvwa (admin/password)"
