"""API de gerenciamento da VPN do TKV.

Responsável por contas, dispositivos (chaves públicas WireGuard), cadastro
de servidores e métricas enviadas pelos agentes dos nós. A API nunca recebe
nem armazena chaves privadas: elas são geradas e guardadas no dispositivo.

Não registra histórico de navegação. Guarda apenas o necessário para operar:
conta, chaves públicas, endereço de túnel atribuído e métricas dos servidores.
"""

__version__ = "0.1.0"
