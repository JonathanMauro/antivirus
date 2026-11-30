#!/usr/bin/env bash
# Instala um nó WireGuard do TKV num Ubuntu 22.04/24.04.
#
# Uso (como root, a partir da pasta vpn/ copiada para o servidor):
#   sudo bash deploy/install-node.sh --api-url https://203.0.113.10:8443 \
#       --token <token do add-server> --api-ca /caminho/cert.pem [--open-tcp 8443]
#
# Configura: WireGuard (wg0), encaminhamento IPv4/IPv6 com NAT, firewall
# nftables (entrada bloqueada exceto SSH, WireGuard e probe), DNS próprio sem
# registro de consultas (unbound, só para clientes do túnel) e o agente.
set -euo pipefail

API_URL=""
TOKEN=""
API_CA=""
WG_PORT=51820
PROBE_PORT=51821
OPEN_TCP=""
V4_NET="10.66.0.0/16"
V4_ADDR="10.66.0.1/16"
V6_NET="fd66:7476:6b76::/64"
V6_ADDR="fd66:7476:6b76::1/64"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --api-url) API_URL="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --api-ca) API_CA="$2"; shift 2 ;;
    --wg-port) WG_PORT="$2"; shift 2 ;;
    --probe-port) PROBE_PORT="$2"; shift 2 ;;
    --open-tcp) OPEN_TCP="$2"; shift 2 ;;
    *) echo "opção desconhecida: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "execute como root" >&2; exit 1; }
[[ -n "$API_URL" && -n "$TOKEN" && -f "$API_CA" ]] || { echo "informe --api-url, --token e --api-ca" >&2; exit 2; }

SRC="$(cd "$(dirname "$0")/.." && pwd)/node/tkv_node_agent.py"
[[ -f "$SRC" ]] || { echo "agente não encontrado em $SRC" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q wireguard-tools nftables unbound python3

WAN="$(ip -o -4 route show to default | awk '{print $5; exit}')"
[[ -n "$WAN" ]] || { echo "interface de saída não encontrada" >&2; exit 1; }
SSH_PORT="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')"
SSH_PORT="${SSH_PORT:-22}"

# --- encaminhamento
cat > /etc/sysctl.d/90-tkv-vpn.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl -q --system

# --- WireGuard: a chave privada é gerada aqui e nunca sai do servidor
install -d -m 700 /etc/wireguard
if [[ ! -f /etc/wireguard/wg0.key ]]; then
  (umask 077; wg genkey > /etc/wireguard/wg0.key)
fi
if [[ ! -f /etc/wireguard/wg0.conf ]]; then
  (umask 077; cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = ${V4_ADDR}, ${V6_ADDR}
ListenPort = ${WG_PORT}
PostUp = wg set %i private-key /etc/wireguard/wg0.key
# Os peers são gerenciados pelo agente (tkv-node); não salvar estado aqui.
SaveConfig = false
EOF
  )
fi
systemctl enable --now wg-quick@wg0

# --- firewall
EXTRA_TCP=""
[[ -n "$OPEN_TCP" ]] && EXTRA_TCP="tcp dport { ${OPEN_TCP} } accept"
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet tkv {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    tcp dport ${SSH_PORT} accept
    udp dport ${WG_PORT} accept
    tcp dport ${PROBE_PORT} accept
    ${EXTRA_TCP}
    # DNS só para clientes do túnel
    iifname "wg0" meta l4proto { tcp, udp } th dport 53 accept
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    # Clientes não enxergam uns aos outros
    iifname "wg0" oifname "wg0" drop
    iifname "wg0" oifname "${WAN}" accept
  }

  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "${WAN}" ip saddr ${V4_NET} masquerade
    oifname "${WAN}" ip6 saddr ${V6_NET} masquerade
  }
}
EOF
systemctl enable nftables
nft -f /etc/nftables.conf

# --- DNS sem registro de consultas
cat > /etc/unbound/unbound.conf.d/tkv.conf <<EOF
server:
  interface: ${V4_ADDR%/*}
  interface: ${V6_ADDR%/*}
  ip-freebind: yes
  access-control: 0.0.0.0/0 refuse
  access-control: ::/0 refuse
  access-control: ${V4_NET} allow
  access-control: ${V6_NET} allow
  verbosity: 0
  log-queries: no
  log-replies: no
  hide-identity: yes
  hide-version: yes
  qname-minimisation: yes
  prefetch: yes
EOF
systemctl enable unbound
systemctl restart unbound

# --- agente
install -d -m 755 /opt/tkv-node
install -m 755 "$SRC" /opt/tkv-node/tkv_node_agent.py
install -d -m 700 /etc/tkv-node
install -m 644 "$API_CA" /etc/tkv-node/api-ca.pem
(umask 077; cat > /etc/tkv-node/agent.json <<EOF
{
  "api_url": "${API_URL}",
  "node_token": "${TOKEN}",
  "api_ca_file": "/etc/tkv-node/api-ca.pem",
  "interface": "wg0",
  "wan_interface": "${WAN}",
  "probe_port": ${PROBE_PORT},
  "interval_s": 30
}
EOF
)

cat > /etc/systemd/system/tkv-node.service <<UNIT
[Unit]
Description=TKV VPN node agent
After=network-online.target wg-quick@wg0.service
Requires=wg-quick@wg0.service

[Service]
ExecStart=/usr/bin/python3 /opt/tkv-node/tkv_node_agent.py /etc/tkv-node/agent.json
Restart=always
RestartSec=5
# Root é necessário para 'wg set'; o restante do sistema fica protegido.
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/run

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now tkv-node
systemctl restart tkv-node

cat <<MSG

Nó instalado. Interface de saída: ${WAN}; SSH liberado na porta ${SSH_PORT}.
Chave pública do nó: $(wg pubkey < /etc/wireguard/wg0.key)
Acompanhe o agente com: journalctl -u tkv-node -f
MSG
