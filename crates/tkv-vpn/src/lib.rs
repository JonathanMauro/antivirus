//! Cliente da VPN do TKV.
//!
//! - [`model`]      — tipos da API de gerenciamento.
//! - [`api`]        — cliente HTTPS (confia só na CA própria da VPN).
//! - [`latency`]    — medição de latência (TCP na porta de probe dos nós).
//! - [`scoring`]    — normalização, pontuação, elegibilidade e política de troca.
//! - [`controller`] — máquina de estados: conectar, verificar, monitorar, failover.
//! - [`ipc`]        — protocolo com o serviço privilegiado `tkv-vpnsvc`.

pub mod api;
pub mod controller;
pub mod error;
pub mod ipc;
pub mod latency;
pub mod model;
pub mod scoring;

pub use controller::{Controller, ControllerSettings, Event, Mode, Phase, Snapshot, Target};
pub use error::{Result, VpnError};
