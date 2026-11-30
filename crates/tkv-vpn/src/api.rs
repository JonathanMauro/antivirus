//! Cliente HTTPS da API de gerenciamento.
//!
//! Com `ca_pem`, confia apenas na CA própria da VPN (instalada pelo
//! `install-api.sh`), ignorando as autoridades do sistema.

use std::time::Duration;

use reqwest::{Certificate, Client, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VpnError};
use crate::model::{DeviceInfo, LoginToken, ServerId, ServerInfo, TunnelConfig};

#[derive(Clone)]
pub struct ApiClient {
    http: Client,
    base: String,
    token: Option<String>,
}

#[derive(Deserialize)]
struct Detail {
    detail: serde_json::Value,
}

#[derive(Deserialize)]
struct Ip {
    ip: String,
}

impl ApiClient {
    pub fn new(base_url: &str, ca_pem: Option<&str>) -> Result<Self> {
        let base = base_url.trim().trim_end_matches('/').to_string();
        if !base.starts_with("https://") {
            return Err(VpnError::Config("o endereço da API precisa começar com https://".into()));
        }
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("TKV/", env!("CARGO_PKG_VERSION")))
            .https_only(true);
        if let Some(pem) = ca_pem.filter(|p| !p.trim().is_empty()) {
            let cert = Certificate::from_pem(pem.as_bytes())
                .map_err(|e| VpnError::Config(format!("certificado da CA inválido: {e}")))?;
            builder = builder.tls_built_in_root_certs(false).add_root_certificate(cert);
        }
        let http = builder.build().map_err(|e| VpnError::Config(e.to_string()))?;
        Ok(Self { http, base, token: None })
    }

    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn req(&self, method: reqwest::Method, path: &str) -> RequestBuilder {
        let mut r = self.http.request(method, format!("{}{}", self.base, path));
        if let Some(t) = &self.token {
            r = r.bearer_auth(t);
        }
        r
    }

    async fn send<T: DeserializeOwned>(&self, rb: RequestBuilder) -> Result<T> {
        let resp = rb.send().await.map_err(network_error)?;
        let status = resp.status();
        if status.is_success() {
            if status == StatusCode::NO_CONTENT {
                return serde_json::from_str("null").map_err(|e| VpnError::Api(e.to_string()));
            }
            return resp.json::<T>().await.map_err(|e| VpnError::Api(format!("resposta inválida: {e}")));
        }
        if status == StatusCode::UNAUTHORIZED && self.token.is_some() {
            return Err(VpnError::Unauthorized);
        }
        let detail = resp
            .json::<Detail>()
            .await
            .ok()
            .map(|d| match d.detail {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            })
            .unwrap_or_else(|| status.to_string());
        if status == StatusCode::CONFLICT {
            return Err(VpnError::ServerUnavailable(detail));
        }
        Err(VpnError::Api(detail))
    }

    pub async fn login(&self, email: &str, password: &str) -> Result<LoginToken> {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
            password: &'a str,
        }
        self.send(self.req(reqwest::Method::POST, "/v1/auth/login").json(&Body { email, password }))
            .await
    }

    pub async fn logout(&self) -> Result<()> {
        self.send::<Option<()>>(self.req(reqwest::Method::POST, "/v1/auth/logout")).await.map(|_| ())
    }

    pub async fn servers(&self) -> Result<Vec<ServerInfo>> {
        self.send(self.req(reqwest::Method::GET, "/v1/servers")).await
    }

    pub async fn register_device(&self, name: &str, public_key: &str) -> Result<DeviceInfo> {
        #[derive(Serialize)]
        struct Body<'a> {
            name: &'a str,
            public_key: &'a str,
        }
        self.send(self.req(reqwest::Method::POST, "/v1/devices").json(&Body { name, public_key }))
            .await
    }

    pub async fn tunnel(&self, server_id: ServerId, device_id: i64) -> Result<TunnelConfig> {
        self.send(
            self.req(reqwest::Method::GET, &format!("/v1/servers/{server_id}/tunnel"))
                .query(&[("device_id", device_id)]),
        )
        .await
    }

    /// IP de origem visto pela API (público sem VPN, de saída com VPN).
    pub async fn my_ip(&self) -> Result<String> {
        self.send::<Ip>(self.req(reqwest::Method::GET, "/v1/ip")).await.map(|i| i.ip)
    }

    /// Host da API (IP), usado para liberá-la no Kill Switch.
    pub fn host_port(&self) -> Option<(String, u16)> {
        let url = reqwest::Url::parse(&self.base).ok()?;
        Some((url.host_str()?.trim_matches(['[', ']']).to_string(), url.port_or_known_default()?))
    }
}

fn network_error(e: reqwest::Error) -> VpnError {
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg = format!("{msg}: {s}");
        src = s.source();
    }
    VpnError::Network(msg)
}
