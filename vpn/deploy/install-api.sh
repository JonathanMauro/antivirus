#!/usr/bin/env bash
# Instala a API de gerenciamento da VPN do TKV num Ubuntu 22.04/24.04.
#
# Uso (como root, a partir da pasta vpn/ copiada para o servidor):
#   sudo bash deploy/install-api.sh --public-ip 203.0.113.10 [--port 8443]
#
# Cria: PostgreSQL local com senha aleatória, venv em /opt/tkv-api, certificado
# TLS com CA própria (o aplicativo confia só nela: /etc/tkv-api/tls/ca.pem) e o
# serviço systemd tkv-api. O firewall é configurado pelo install-node.sh
# (use --open-tcp 8443 ao instalar o nó nesta mesma máquina).
set -euo pipefail

PUBLIC_IP=""
PORT=8443
while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-ip) PUBLIC_IP="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    *) echo "opção desconhecida: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "execute como root" >&2; exit 1; }
[[ -n "$PUBLIC_IP" ]] || { echo "informe --public-ip" >&2; exit 2; }

SRC="$(cd "$(dirname "$0")/.." && pwd)/backend"
[[ -f "$SRC/pyproject.toml" ]] || { echo "backend não encontrado em $SRC" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q postgresql python3-venv python3-pip openssl

# Usuário de sistema sem login.
id tkv-api &>/dev/null || useradd --system --home /opt/tkv-api --shell /usr/sbin/nologin tkv-api
install -d -m 755 /opt/tkv-api
install -d -m 750 -o root -g tkv-api /etc/tkv-api /etc/tkv-api/tls

# Banco: cria papel e base uma única vez; a senha fica só no arquivo env (600).
ENV_FILE=/etc/tkv-api/env
if [[ ! -f "$ENV_FILE" ]]; then
  DB_PASS="$(openssl rand -hex 24)"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -q <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tkv') THEN
    CREATE ROLE tkv LOGIN PASSWORD '${DB_PASS}';
  ELSE
    ALTER ROLE tkv PASSWORD '${DB_PASS}';
  END IF;
END \$\$;
SQL
  sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='tkv'" | grep -q 1 \
    || sudo -u postgres createdb -O tkv tkv
  umask 077
  echo "TKV_DATABASE_URL=postgresql+psycopg://tkv:${DB_PASS}@127.0.0.1/tkv" > "$ENV_FILE"
  umask 022
  chown root:tkv-api "$ENV_FILE"
  chmod 640 "$ENV_FILE"
fi

# TLS: CA própria (o aplicativo e os agentes confiam só nela) e certificado do
# servidor com o IP público no SAN. A chave da CA fica só com o root.
CA=/etc/tkv-api/tls/ca.pem
CA_KEY=/etc/tkv-api/tls/ca.key
CERT=/etc/tkv-api/tls/cert.pem
KEY=/etc/tkv-api/tls/key.pem
if [[ ! -f "$CA" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=TKV VPN CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$CA_KEY" -out "$CA" 2>/dev/null
  chmod 600 "$CA_KEY"
  chmod 644 "$CA"
  rm -f "$CERT" "$KEY"
fi
if [[ ! -f "$CERT" ]]; then
  EXT="$(mktemp)"
  CSR="$(mktemp)"
  cat > "$EXT" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:${PUBLIC_IP}
EOF
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=${PUBLIC_IP}" -keyout "$KEY" -out "$CSR" 2>/dev/null
  openssl x509 -req -in "$CSR" -CA "$CA" -CAkey "$CA_KEY" -CAcreateserial \
    -days 825 -sha256 -extfile "$EXT" -out "$CERT" 2>/dev/null
  rm -f "$CSR" "$EXT"
  chown root:tkv-api "$KEY" "$CERT"
  chmod 640 "$KEY"
  chmod 644 "$CERT"
fi

# Código da API num venv próprio.
python3 -m venv /opt/tkv-api/venv
/opt/tkv-api/venv/bin/pip install -q --upgrade pip
/opt/tkv-api/venv/bin/pip install -q "$SRC"

cat > /etc/systemd/system/tkv-api.service <<UNIT
[Unit]
Description=TKV VPN API
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=tkv-api
Group=tkv-api
EnvironmentFile=${ENV_FILE}
ExecStart=/opt/tkv-api/venv/bin/uvicorn tkv_vpn_api.main:app --host 0.0.0.0 --port ${PORT} \\
  --ssl-keyfile ${KEY} --ssl-certfile ${CERT} --no-server-header --no-access-log
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

# Atalho para administração: tkv-admin create-user ..., tkv-admin add-server ...
cat > /usr/local/bin/tkv-admin <<'SH'
#!/usr/bin/env bash
set -a; . /etc/tkv-api/env; set +a
exec /opt/tkv-api/venv/bin/python -m tkv_vpn_api.admin "$@"
SH
chmod 750 /usr/local/bin/tkv-admin

systemctl daemon-reload
systemctl enable --now tkv-api
systemctl restart tkv-api

FP="$(openssl x509 -in "$CA" -noout -fingerprint -sha256 | cut -d= -f2)"
cat <<MSG

API instalada: https://${PUBLIC_IP}:${PORT}
CA (copie para o aplicativo TKV e use no --api-ca dos nós): ${CA}
Impressão digital SHA-256: ${FP}

Próximos passos:
  tkv-admin create-user voce@exemplo.com
  tkv-admin add-server --code br-sao-1 --country-code BR --country Brasil \\
      --city "São Paulo" --endpoint ${PUBLIC_IP}
MSG
