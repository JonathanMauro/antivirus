use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq)]
pub enum VpnError {
    #[error("sessão expirada ou inválida; entre novamente")]
    Unauthorized,
    #[error("{0}")]
    Api(String),
    #[error("sem conexão com o servidor de gerenciamento: {0}")]
    Network(String),
    #[error("serviço da VPN não está instalado ou não está em execução")]
    ServiceUnavailable,
    #[error("serviço da VPN: {0}")]
    Service(String),
    #[error("servidor indisponível: {0}")]
    ServerUnavailable(String),
    #[error("nenhum servidor disponível atende aos requisitos")]
    NoServer,
    #[error("o túnel não respondeu: {0}")]
    TunnelCheck(String),
    #[error("configuração: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, VpnError>;
