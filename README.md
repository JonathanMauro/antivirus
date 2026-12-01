# TKV Antivírus

<p align="center"><img src="app/app-icon.png" width="128" alt="TKV"></p>

Antivírus para Windows com arquitetura modular: núcleo em Rust, interface em Tauri e camada de IA em Python.
Os requisitos completos estão em [Projeto_Antivirus_Requisitos_e_Arquitetura.txt](Projeto_Antivirus_Requisitos_e_Arquitetura.txt).

## Estrutura

```
crates/tkv-core/   Núcleo: SHA-256, PE, YARA, heurísticas, IA, scanner, tempo real
crates/tkv-cli/    CLI "tkv" para testar o motor e gerar o dataset da IA
crates/tkv-vpn/    VPN: cliente da API, latência, pontuação, failover e protocolo IPC
crates/tkv-vpnsvc/ VPN: serviço Windows (WireGuardNT, DNS, Kill Switch via WFP)
vpn/               VPN: API de gerenciamento, agente dos nós e instaladores (ver vpn/README.md)
app/               Aplicativo desktop Tauri (ver app/README.md)
ml/                Treino do modelo de IA (Isolation Forest, scikit-learn)
models/            Modelo treinado, incluído no instalador
rules/yara/        Regras YARA
signatures/        Base de assinaturas por hash
```

## Ambiente

1. **Rust:** instale pelo <https://rustup.rs>. Ele vai pedir o *Visual Studio Build Tools* com a carga "Desenvolvimento para desktop com C++".
2. **Node.js LTS:** necessário para a interface Tauri.
3. **Python 3.10+:** já instalado.

## Comandos

```powershell
# Núcleo
cargo test
cargo run -p tkv-cli -- scan C:\caminho\para\pasta
cargo run -p tkv-cli -- scan . --signatures signatures\hashes.txt --json
cargo run -p tkv-cli -- hash arquivo.exe
cargo run -p tkv-cli -- inspect arquivo.exe          # PE, YARA, heurísticas e veredito
cargo run -p tkv-cli -- scan C:\pasta --rules rules\yara

# Histórico e quarentena
cargo run -p tkv-cli -- scan C:\pasta --quarantine   # isola só os MALICIOSOS
cargo run -p tkv-cli -- history                      # últimas varreduras
cargo run -p tkv-cli -- history 3                    # detecções da varredura #3
cargo run -p tkv-cli -- quarantine list [--all]
cargo run -p tkv-cli -- quarantine add arquivo.exe
cargo run -p tkv-cli -- quarantine restore <id> [--overwrite]
cargo run -p tkv-cli -- quarantine delete <id>

# IA (ver seção "Inteligência artificial")
cargo run -p tkv-cli -- features C:\Windows\System32 "C:\Program Files" -o ml\data\limpos.csv
cd ml
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest
python -m tkv_ml.train data\limpos.csv ..\models\anomaly_v1.json

# Aplicativo
cd app
npm install
npm run dev        # desenvolvimento
npm run build      # instalador em target\release\bundle\nsis
```

## Dados locais

Os dados ficam em `%LOCALAPPDATA%\TKV`, ou no diretório indicado em `--data-dir`. Uma pasta antiga `%LOCALAPPDATA%\ThugasKillVirus` é renomeada automaticamente.

- `tkv.db`: banco SQLite com as varreduras, as detecções, a quarentena e as configurações.
- `models\anomaly_v1.json` (opcional): modelo de IA próprio, com prioridade sobre o do instalador.
- `rules\*.yar` (opcional): regras YARA próprias.
- `quarantine\<id>.qtn`: arquivos isolados. O conteúdo é cifrado com XOR, o que impede que sejam executados ou detectados de novo. Na restauração, o SHA-256 é conferido.

Ao usar `--quarantine`, só os arquivos **maliciosos** (assinatura confirmada) são isolados automaticamente. Os **suspeitos** (detectados só por heurística) aparecem no relatório e podem ser isolados manualmente com `quarantine add`.

## Motor de detecção

O veredito segue esta ordem de prioridade:

1. **Assinatura por hash (SHA-256):** **malicioso**, com risco 100.
2. **Regra YARA marcada como `malicious = true`:** **malicioso**, com risco 100.
3. **Soma das pontuações** das heurísticas, das demais regras YARA e da IA: 40 pontos ou mais classificam o arquivo como **suspeito**.

Cada detecção recebe uma **categoria**: teste, cavalo de Troia, ransomware, worm, backdoor, spyware, adware, programa indesejado, ferramenta de ataque, exploit, downloader ou genérico.

### Heurísticas (Risk Score)

| Sinal | Pontos |
|---|---|
| Extensão dupla enganosa (`fatura.pdf.exe`) | 45 |
| Executável PE com extensão de não executável | 35 |
| Importa funções de injeção de código em outros processos (só .exe) | 35 |
| Importa funções de *process hollowing* (só .exe) | 30 |
| Seção de empacotador conhecido (UPX, VMProtect, Themida…) | 25 |
| Ponto de entrada fora das seções ou em seção de dados | 25 |
| Arquivo não PE com entropia acima de 7.2 | 25 |
| Seção de código com entropia acima de 7.2 (código cifrado) | 20 |
| Importa funções de captura de teclado (só .exe) | 20 |
| Seção gravável e executável | 15 |
| Executável sem funções importadas / com até 3 | 15 / 10 |
| PE sem extensão | 10 |
| IA: estrutura anômala em relação a executáveis legítimos | 20 |

Arquivos de até 64 MB passam por análise profunda (estrutura PE e YARA). Arquivos maiores recebem só a verificação de hash e de cabeçalho.

### Falsos positivos medidos

Varredura completa de `C:\Windows\System32`: 17.386 arquivos (4,5 GB). Dois falsos positivos encontrados e corrigidos:

- `kernel32.dll`: as combinações de funções agora valem só para executáveis, não para DLLs.
- `Microsoft.PowerShell.Utility.psd1`: a regra YARA agora exige a estrutura real de download e execução, e não só os nomes dos comandos.

Os testes automatizados cobrem os dois casos.

As assinaturas aceitam um terceiro campo opcional com a categoria: `<sha256>;<nome>;<categoria>`.

## Inteligência artificial

A IA é uma camada **complementar**: sozinha, ela soma 20 pontos e nunca chega aos 40 que tornam um arquivo suspeito. Ela só pesa quando reforça outros sinais.

- **Modelo:** *Isolation Forest* (scikit-learn), treinado somente com executáveis legítimos. Ele aprende como é um PE "normal" e aponta os que fogem do padrão.
- **Atributos:** 20, extraídos **pelo próprio Rust** (`tkv features`): tamanho, entropia, seções, importações, assinatura digital, .NET, ponto de entrada, empacotador etc. O mesmo código gera o dataset e analisa os arquivos, então treino e uso nunca divergem.
- **Exportação:** as árvores vão para JSON (`models/anomaly_v1.json`) e o Rust calcula a pontuação sem Python. O arquivo traz amostras de conferência; o Rust se recusa a carregar o modelo se não reproduzir as pontuações do scikit-learn com precisão de 1e-9.
- **Modelo atual:** __MODEL_STATS__

## Proteção em tempo real

O aplicativo monitora Downloads, Área de Trabalho, Documentos, Temp e a pasta Inicializar. Todo arquivo criado, alterado ou renomeado é analisado assim que para de ser gravado (1,2 s sem escrita). Um download grande é analisado uma única vez, ao terminar.

- Detecções viram uma notificação do Windows, que não rouba o foco, e entram no Histórico como "Proteção em tempo real".
- Arquivos **maliciosos** são isolados automaticamente se a opção estiver ligada. Os **suspeitos** são só relatados (modo de observação).
- Fechar a janela mantém o TKV na bandeja do sistema com a proteção ativa. Para encerrar, use **Sair** no ícone da bandeja.
- A opção "Iniciar com o Windows" cria uma entrada em `HKCU\...\Run` e abre o app direto na bandeja.
- Arquivos que só existem na nuvem (OneDrive) são ignorados, para não forçar o download.

## VPN

Túnel WireGuard integrado ao app, com servidores próprios gerenciados por uma API. A parte de servidor (API, agente dos nós e instalação no Ubuntu) está em [vpn/README.md](vpn/README.md).

```
 App TKV (usuário) ──named pipe──▶ tkv-vpnsvc (SYSTEM) ──▶ WireGuardNT + filtros WFP
      │                                  └─ chave privada (DPAPI, nunca sai do serviço)
      └──HTTPS (CA própria)──▶ API ──▶ lista de servidores, métricas, config do túnel
```

- **Modo manual:** escolha o servidor na lista (país, cidade, latência, carga, estabilidade). Servidores indisponíveis não podem ser escolhidos, e o motivo aparece na lista.
- **Modo automático:** mede a latência (TCP na porta de probe de cada nó), descarta offline e fora dos requisitos e calcula uma nota com as métricas normalizadas: latência 35%, carga 30%, banda livre 20% e estabilidade 15%, mais um bônus opcional para o país preferido. Depois conecta ao melhor e verifica o túnel (handshake e IP de saída visto pela API).
- **Failover e reconexão:** se o túnel cai (sem handshake por 3 min ou servidor offline na API), tenta o próximo candidato com espera crescente. Um servidor que falhou fica de fora por 30 s, 1 min, 2 min… até 10 min.
- **Sem trocas desnecessárias:** a troca por desempenho é opcional e exige 10 min no servidor atual, 15 min desde a última troca e ganho de pelo menos 0,15 na nota. O usuário é avisado por notificação.
- **Kill Switch:** filtros WFP bloqueiam todo tráfego fora do túnel, exceto a própria infraestrutura da VPN (API e portas dos nós), DHCP/NDP e, opcionalmente, a rede local. Os filtros entram em transação **antes** de o túnel subir, ficam ativos durante reconexões e só saem quando o usuário desconecta. A sessão WFP é dinâmica: se o serviço morrer, o Windows remove os filtros (não deixa o PC sem internet).
- **DNS e IPv6:** DNS do adaptador apontando para o unbound do nó; porta 53 bloqueada para qualquer outro destino; IPv6 fora do túnel bloqueado.
- **Chaves e credenciais:** a chave privada é gerada no serviço, cifrada com DPAPI (conta SYSTEM) numa pasta acessível só a SYSTEM/Administradores. O token da API fica cifrado com DPAPI do usuário. A senha nunca é salva.

```powershell
cd app
npm run vpnsvc                                         # compila o serviço (debug)
# Terminal de ADMINISTRADOR, na raiz do projeto:
powershell -ExecutionPolicy Bypass -File scripts\fetch-wireguard-nt.ps1
copy app\src-tauri\bin\wireguard.dll target\debug\
target\debug\tkv-vpnsvc.exe install                    # ou: console (primeiro plano)
```

O instalador (`npm run build`) já inclui o serviço e o `wireguard.dll` e registra o serviço `TKVVpn`. Por isso ele agora instala para todos os usuários e pede administrador.

## Aparência

Modo claro (branco, azul e cinza, com detalhes pretos) e modo noturno (preto, azul e cinza, com detalhes brancos). Para alternar, use o botão na barra lateral ou **Configurações → Aparência**. A escolha fica salva.

## Próximos passos

- **Serviço Windows:** mover o motor para um serviço (LocalSystem) com IPC para a interface, para proteger também quando ninguém estiver logado e analisar pastas protegidas.
- **Monitoramento de processos** e, em ambiente controlado, estudo de um minifiltro de kernel.
- **Random Forest** supervisionado, quando houver um dataset rotulado de malware obtido com segurança (VM isolada).
- **Atualização assinada** de assinaturas, regras e modelos; proteção contra adulteração.

## Segurança no desenvolvimento

- Teste malware real **somente** em uma máquina virtual isolada.
- Para validar a detecção, use o arquivo **EICAR**. Os testes automatizados o montam em memória e nunca o gravam em disco (o Windows Defender o apagaria na hora).
- Nunca versione amostras. As pastas `samples/` e `quarantine/` estão no `.gitignore`.
