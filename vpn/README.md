# VPN do TKV — lado servidor

| Pasta | Conteúdo |
|---|---|
| `backend/` | API de gerenciamento (FastAPI + PostgreSQL): contas, dispositivos, servidores e métricas |
| `node/` | Agente de cada nó WireGuard: métricas, sincronização de peers e porta de latência |
| `deploy/` | Instaladores para Ubuntu 22.04/24.04 |

## Como as peças se encaixam

```
 App TKV (Windows) ──HTTPS──▶ API (FastAPI) ◀──HTTPS── agente do nó (a cada 30 s)
        │                        │                    │  heartbeat: CPU, memória, banda, peers
        │                     PostgreSQL              │  busca peers autorizados → wg set
        └──── túnel WireGuard (UDP 51820) ──────────▶ nó (wg0 + NAT + DNS unbound)
```

- **Chaves privadas nunca trafegam.** O dispositivo gera o par de chaves e envia só a pública; o nó gera a sua e informa a pública no heartbeat.
- Cada dispositivo recebe o mesmo endereço de túnel em todos os nós (`10.66.0.x` e `fd66:7476:6b76::x`), então trocar de servidor não exige novo cadastro.
- A API usa uma **CA própria**: o app e os agentes confiam apenas nela (`/etc/tkv-api/tls/ca.pem`), sem depender de domínio.
- Nenhum componente registra tráfego, destinos ou consultas DNS. Guardam-se apenas conta, chaves públicas, endereço atribuído e métricas operacionais dos servidores.

## Instalação (primeiro servidor: API + nó na mesma máquina)

Requisitos: VPS Ubuntu 22.04 ou 24.04 com IP público, acesso root por SSH e as portas UDP 51820, TCP 51821 e TCP 8443 liberadas no painel do provedor, se houver firewall externo.

```bash
# No seu computador: copie a pasta vpn/ para o servidor
scp -r vpn root@IP_DO_SERVIDOR:/root/tkv-vpn

# No servidor
cd /root/tkv-vpn
sudo bash deploy/install-api.sh --public-ip IP_DO_SERVIDOR
tkv-admin create-user voce@exemplo.com
tkv-admin add-server --code br-sao-1 --country-code BR --country Brasil \
    --city "São Paulo" --endpoint IP_DO_SERVIDOR          # imprime o token do nó
sudo bash deploy/install-node.sh --api-url https://IP_DO_SERVIDOR:8443 \
    --token TOKEN_DO_NO --api-ca /etc/tkv-api/tls/ca.pem --open-tcp 8443
tkv-admin list-servers                                   # deve aparecer "online" em até 30 s
```

## Servidores adicionais (só nó)

```bash
# No servidor da API
tkv-admin add-server --code us-nyc-1 --country-code US --country "Estados Unidos" \
    --city "Nova York" --endpoint IP_DO_NOVO_NO
# Copie vpn/ e /etc/tkv-api/tls/ca.pem para o novo nó e, nele:
sudo bash deploy/install-node.sh --api-url https://IP_DA_API:8443 \
    --token TOKEN_DO_NO --api-ca /root/ca.pem
```

## Administração

| Comando | Efeito |
|---|---|
| `tkv-admin create-user EMAIL` | Cria conta (pede a senha, mínimo 10 caracteres) |
| `tkv-admin set-password EMAIL` | Troca a senha e encerra as sessões |
| `tkv-admin add-server ...` | Cadastra nó e mostra o token do agente (uma vez) |
| `tkv-admin rotate-node-token CODE` | Gera novo token para o nó |
| `tkv-admin disable-server CODE` / `enable-server CODE` | Retira/devolve o nó da lista |
| `tkv-admin list-servers` | Estado, carga e estabilidade |

## Firewall do nó (nftables)

- Entrada bloqueada, exceto: SSH (porta detectada do `sshd`), WireGuard (UDP 51820), probe de latência (TCP 51821), portas extras de `--open-tcp` e DNS apenas vindo do túnel.
- Encaminhamento: apenas túnel → internet; clientes não se enxergam entre si.
- NAT (masquerade) para IPv4 e IPv6 do túnel.

## Desenvolvimento

```bash
cd vpn/backend
python -m venv .venv && .venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m pytest ..\backend\tests ..\node\tests
```

## Limitações conhecidas (protótipo)

- O esquema do banco é criado automaticamente na inicialização; não há migrações (Alembic) ainda.
- O limite de tentativas de login fica em memória do processo da API.
- O certificado da API vale 825 dias; para renovar, apague `/etc/tkv-api/tls/cert.pem` e rode o `install-api.sh` de novo (a CA é mantida).
