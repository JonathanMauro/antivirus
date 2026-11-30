//! Kill Switch e proteção contra vazamentos com o Windows Filtering Platform.
//!
//! Os filtros ficam numa sessão WFP *dinâmica*: se o serviço terminar (mesmo
//! por falha), o Windows remove os filtros. Isso evita deixar o computador sem
//! internet por um processo morto, ao custo de não proteger se o serviço cair.
//!
//! Prioridades (peso maior vence dentro da subcamada do TKV):
//!
//! | Peso | Regra                                                         |
//! |------|---------------------------------------------------------------|
//! | 15   | permitir loopback; permitir DNS para os servidores do túnel    |
//! | 14   | bloquear DNS (porta 53) para qualquer outro destino            |
//! | 12   | permitir: interface do túnel, infraestrutura da VPN, DHCP, NDP, LAN |
//! | 0    | bloquear todo o resto (Kill Switch, ou só IPv6 contra vazamento) |
//!
//! Um bloqueio de qualquer subcamada prevalece sobre permissões de outras
//! (como as do Firewall do Windows), então o tráfego fora do túnel não passa.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tkv_vpn::ipc::{AllowedRemote, Proto, Protection};

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    ConnectV4,
    RecvV4,
    ConnectV6,
    RecvV6,
}

impl Layer {
    pub const V4: [Layer; 2] = [Layer::ConnectV4, Layer::RecvV4];
    pub const V6: [Layer; 2] = [Layer::ConnectV6, Layer::RecvV6];
    #[cfg(test)]
    pub const ALL: [Layer; 4] = [Layer::ConnectV4, Layer::RecvV4, Layer::ConnectV6, Layer::RecvV6];
    pub const CONNECT: [Layer; 2] = [Layer::ConnectV4, Layer::ConnectV6];

    pub fn is_v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::RecvV6)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Interface(u64),
    Loopback,
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    RemoteV4(Ipv4Addr, u8),
    RemoteV6(Ipv6Addr, u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub name: &'static str,
    pub layer: Layer,
    pub weight: u8,
    pub action: Action,
    pub conds: Vec<Cond>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FirewallConfig {
    pub tunnel_luid: u64,
    pub protection: Protection,
    pub dns: Vec<IpAddr>,
    pub infrastructure: Vec<AllowedRemote>,
}

impl FirewallConfig {
    pub fn needs_filters(&self) -> bool {
        let p = self.protection;
        p.kill_switch || p.block_ipv6_leak || (p.block_dns_leak && !self.dns.is_empty())
    }
}

const LAN_V4: [(Ipv4Addr, u8); 6] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];

fn lan_v6() -> [(Ipv6Addr, u8); 3] {
    [
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ]
}

fn push(rules: &mut Vec<Rule>, name: &'static str, layers: &[Layer], weight: u8, action: Action, conds: Vec<Cond>) {
    for &layer in layers {
        rules.push(Rule { name, layer, weight, action, conds: conds.clone() });
    }
}

/// Regras "permitir o essencial" de uma família, usadas pelo Kill Switch e pela
/// proteção de IPv6.
fn essentials(rules: &mut Vec<Rule>, cfg: &FirewallConfig, layers: &[Layer]) {
    let v6 = layers.iter().any(|l| l.is_v6());
    push(rules, "TKV: túnel", layers, 12, Action::Permit, vec![Cond::Interface(cfg.tunnel_luid)]);
    push(rules, "TKV: loopback", layers, 15, Action::Permit, vec![Cond::Loopback]);

    for r in &cfg.infrastructure {
        let addr = match (r.ip, v6) {
            (IpAddr::V4(a), false) => Cond::RemoteV4(a, 32),
            (IpAddr::V6(a), true) => Cond::RemoteV6(a, 128),
            _ => continue,
        };
        let proto = match r.proto {
            Proto::Tcp => IPPROTO_TCP,
            Proto::Udp => IPPROTO_UDP,
        };
        push(
            rules,
            "TKV: infraestrutura da VPN",
            layers,
            12,
            Action::Permit,
            vec![addr, Cond::RemotePort(r.port), Cond::Protocol(proto)],
        );
    }

    if v6 {
        push(
            rules,
            "TKV: DHCPv6",
            layers,
            12,
            Action::Permit,
            vec![Cond::Protocol(IPPROTO_UDP), Cond::LocalPort(546), Cond::RemotePort(547)],
        );
        // Descoberta de vizinhos/roteadores: ICMPv6 com endereços de enlace e multicast.
        for (net, len) in [(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16)] {
            push(
                rules,
                "TKV: NDP",
                layers,
                12,
                Action::Permit,
                vec![Cond::Protocol(IPPROTO_ICMPV6), Cond::RemoteV6(net, len)],
            );
        }
    } else {
        push(
            rules,
            "TKV: DHCP",
            layers,
            12,
            Action::Permit,
            vec![Cond::Protocol(IPPROTO_UDP), Cond::LocalPort(68), Cond::RemotePort(67)],
        );
    }

    if cfg.protection.allow_lan {
        if v6 {
            for (net, len) in lan_v6() {
                push(rules, "TKV: rede local", layers, 12, Action::Permit, vec![Cond::RemoteV6(net, len)]);
            }
        } else {
            for (net, len) in LAN_V4 {
                push(rules, "TKV: rede local", layers, 12, Action::Permit, vec![Cond::RemoteV4(net, len)]);
            }
        }
    }

    push(rules, "TKV: bloquear fora do túnel", layers, 0, Action::Block, vec![]);
}

/// Monta a lista de filtros para a configuração. Lista vazia = sem filtros.
pub fn plan(cfg: &FirewallConfig) -> Vec<Rule> {
    let mut rules = Vec::new();
    let p = cfg.protection;

    if p.kill_switch {
        essentials(&mut rules, cfg, &Layer::V4);
        essentials(&mut rules, cfg, &Layer::V6);
    } else if p.block_ipv6_leak {
        essentials(&mut rules, cfg, &Layer::V6);
    }

    if p.block_dns_leak && !cfg.dns.is_empty() {
        for &layer in &Layer::CONNECT {
            let conds: Vec<Cond> = cfg
                .dns
                .iter()
                .filter_map(|ip| match (ip, layer.is_v6()) {
                    (IpAddr::V4(a), false) => Some(Cond::RemoteV4(*a, 32)),
                    (IpAddr::V6(a), true) => Some(Cond::RemoteV6(*a, 128)),
                    _ => None,
                })
                .collect();
            if !conds.is_empty() {
                // Condições com o mesmo campo são combinadas com OU pelo WFP.
                let mut c = conds;
                c.push(Cond::RemotePort(53));
                push(&mut rules, "TKV: DNS do túnel", &[layer], 15, Action::Permit, c);
            }
            if !rules.iter().any(|r| r.layer == layer && r.conds == vec![Cond::Loopback]) {
                push(&mut rules, "TKV: loopback", &[layer], 15, Action::Permit, vec![Cond::Loopback]);
            }
            push(&mut rules, "TKV: bloquear DNS fora do túnel", &[layer], 14, Action::Block, vec![Cond::RemotePort(53)]);
        }
    }
    rules
}

// ------------------------------------------------------------------ WFP

#[cfg(windows)]
pub use wfp::Firewall;

#[cfg(windows)]
mod wfp {
    use std::io;
    use std::ptr;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    use super::*;
    use crate::winsec::{wide, win32_result};

    /// Subcamada própria do TKV (GUID fixo para facilitar diagnóstico).
    const SUBLAYER: GUID = GUID::from_u128(0x7c1f_3d2a_9b4e_4f6a_8d21_5e7a_c0b9_1f34);

    fn layer_key(l: Layer) -> GUID {
        match l {
            Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::RecvV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Layer::RecvV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    pub struct Firewall {
        engine: HANDLE,
        filters: Vec<u64>,
    }

    // O handle do motor WFP pode ser usado de outra thread (acesso serializado pelo Mutex do serviço).
    unsafe impl Send for Firewall {}

    impl Firewall {
        pub fn open() -> io::Result<Self> {
            let name = wide("TKV VPN");
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.displayData.name = name.as_ptr() as *mut u16;
            session.txnWaitTimeoutInMSec = 5000;
            let mut engine: HANDLE = ptr::null_mut();
            win32_result(
                unsafe { FwpmEngineOpen0(ptr::null(), RPC_C_AUTHN_WINNT, ptr::null(), &session, &mut engine) },
                "FwpmEngineOpen0",
            )?;
            let fw = Self { engine, filters: Vec::new() };

            let sl_name = wide("TKV VPN");
            let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
            sublayer.subLayerKey = SUBLAYER;
            sublayer.displayData.name = sl_name.as_ptr() as *mut u16;
            sublayer.weight = u16::MAX;
            win32_result(unsafe { FwpmSubLayerAdd0(fw.engine, &sublayer, ptr::null_mut()) }, "FwpmSubLayerAdd0")?;
            Ok(fw)
        }

        pub fn active(&self) -> bool {
            !self.filters.is_empty()
        }

        /// Troca todos os filtros numa única transação: não há instante sem proteção.
        pub fn apply(&mut self, rules: &[Rule]) -> io::Result<()> {
            win32_result(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "FwpmTransactionBegin0")?;
            let result = (|| {
                for &id in &self.filters {
                    win32_result(unsafe { FwpmFilterDeleteById0(self.engine, id) }, "FwpmFilterDeleteById0")?;
                }
                let mut ids = Vec::with_capacity(rules.len());
                for r in rules {
                    ids.push(self.add(r)?);
                }
                Ok(ids)
            })();
            match result {
                Ok(ids) => {
                    win32_result(unsafe { FwpmTransactionCommit0(self.engine) }, "FwpmTransactionCommit0")?;
                    self.filters = ids;
                    Ok(())
                }
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(self.engine) };
                    Err(e)
                }
            }
        }

        pub fn clear(&mut self) -> io::Result<()> {
            self.apply(&[])
        }

        fn add(&self, rule: &Rule) -> io::Result<u64> {
            // Valores referenciados por ponteiro precisam viver até FwpmFilterAdd0 retornar.
            let mut u64s: Vec<Box<u64>> = Vec::new();
            let mut v4s: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
            let mut v6s: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(rule.conds.len());

            for c in &rule.conds {
                let mut fc: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                fc.matchType = FWP_MATCH_EQUAL;
                match *c {
                    Cond::Interface(luid) => {
                        fc.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                        fc.conditionValue.r#type = FWP_UINT64;
                        u64s.push(Box::new(luid));
                        fc.conditionValue.Anonymous.uint64 = &mut **u64s.last_mut().unwrap();
                    }
                    Cond::Loopback => {
                        fc.fieldKey = FWPM_CONDITION_FLAGS;
                        fc.matchType = FWP_MATCH_FLAGS_ALL_SET;
                        fc.conditionValue.r#type = FWP_UINT32;
                        fc.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                    }
                    Cond::Protocol(p) => {
                        fc.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                        fc.conditionValue.r#type = FWP_UINT8;
                        fc.conditionValue.Anonymous.uint8 = p;
                    }
                    Cond::LocalPort(p) => {
                        fc.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                        fc.conditionValue.r#type = FWP_UINT16;
                        fc.conditionValue.Anonymous.uint16 = p;
                    }
                    Cond::RemotePort(p) => {
                        fc.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                        fc.conditionValue.r#type = FWP_UINT16;
                        fc.conditionValue.Anonymous.uint16 = p;
                    }
                    Cond::RemoteV4(addr, len) => {
                        fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                        fc.conditionValue.r#type = FWP_V4_ADDR_MASK;
                        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
                        // O WFP usa endereços IPv4 na ordem do host.
                        v4s.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(addr) & mask, mask }));
                        fc.conditionValue.Anonymous.v4AddrMask = &mut **v4s.last_mut().unwrap();
                    }
                    Cond::RemoteV6(addr, len) => {
                        fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                        fc.conditionValue.r#type = FWP_V6_ADDR_MASK;
                        v6s.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: addr.octets(), prefixLength: len }));
                        fc.conditionValue.Anonymous.v6AddrMask = &mut **v6s.last_mut().unwrap();
                    }
                }
                conds.push(fc);
            }

            let name = wide(rule.name);
            let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
            f.displayData.name = name.as_ptr() as *mut u16;
            f.layerKey = layer_key(rule.layer);
            f.subLayerKey = SUBLAYER;
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = rule.weight;
            f.numFilterConditions = conds.len() as u32;
            f.filterCondition = if conds.is_empty() { ptr::null_mut() } else { conds.as_mut_ptr() };
            f.action.r#type = match rule.action {
                Action::Permit => FWP_ACTION_PERMIT,
                Action::Block => FWP_ACTION_BLOCK,
            };
            // Sem FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: as permissões do TKV não
            // anulam bloqueios do Firewall do Windows ou de outros produtos.
            let mut id = 0u64;
            win32_result(
                unsafe { FwpmFilterAdd0(self.engine, &f, ptr::null_mut(), &mut id) },
                "FwpmFilterAdd0",
            )?;
            drop((u64s, v4s, v6s, name));
            Ok(id)
        }
    }

    impl Drop for Firewall {
        fn drop(&mut self) {
            // Fechar a sessão dinâmica remove todos os filtros e a subcamada.
            unsafe { FwpmEngineClose0(self.engine) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(p: Protection) -> FirewallConfig {
        FirewallConfig {
            tunnel_luid: 42,
            protection: p,
            dns: vec!["10.66.0.1".parse().unwrap(), "fd66:7476:6b76::1".parse().unwrap()],
            infrastructure: vec![
                AllowedRemote { ip: "203.0.113.10".parse().unwrap(), port: 51820, proto: Proto::Udp },
                AllowedRemote { ip: "203.0.113.10".parse().unwrap(), port: 8443, proto: Proto::Tcp },
            ],
        }
    }

    #[test]
    fn nothing_enabled_means_no_filters() {
        let c = cfg(Protection::default());
        assert!(!c.needs_filters());
        assert!(plan(&c).is_empty());
    }

    #[test]
    fn kill_switch_blocks_everything_on_all_layers_but_permits_tunnel_and_infra() {
        let rules = plan(&cfg(Protection { kill_switch: true, ..Default::default() }));
        for layer in Layer::ALL {
            let block = rules.iter().find(|r| r.layer == layer && r.action == Action::Block && r.conds.is_empty());
            assert!(block.is_some_and(|r| r.weight == 0), "sem bloqueio geral em {layer:?}");
            assert!(rules
                .iter()
                .any(|r| r.layer == layer && r.action == Action::Permit && r.conds == vec![Cond::Interface(42)]));
        }
        let infra: Vec<_> = rules.iter().filter(|r| r.name == "TKV: infraestrutura da VPN").collect();
        // 2 destinos IPv4 × 2 camadas IPv4.
        assert_eq!(infra.len(), 4);
        assert!(infra.iter().all(|r| !r.layer.is_v6()));
        assert!(!rules.iter().any(|r| r.name == "TKV: rede local"));
    }

    #[test]
    fn dns_leak_protection_blocks_port_53_except_tunnel_dns() {
        let rules = plan(&cfg(Protection { block_dns_leak: true, ..Default::default() }));
        let permit_v4 = rules
            .iter()
            .find(|r| r.layer == Layer::ConnectV4 && r.name == "TKV: DNS do túnel")
            .unwrap();
        assert_eq!(permit_v4.conds, vec![Cond::RemoteV4("10.66.0.1".parse().unwrap(), 32), Cond::RemotePort(53)]);
        let block = rules
            .iter()
            .find(|r| r.layer == Layer::ConnectV4 && r.action == Action::Block)
            .unwrap();
        assert!(permit_v4.weight > block.weight);
        assert_eq!(block.conds, vec![Cond::RemotePort(53)]);
        // Sem Kill Switch nem IPv6: nenhum bloqueio geral.
        assert!(!rules.iter().any(|r| r.action == Action::Block && r.conds.is_empty()));
    }

    #[test]
    fn ipv6_leak_protection_only_touches_ipv6_layers() {
        let rules = plan(&cfg(Protection { block_ipv6_leak: true, ..Default::default() }));
        assert!(!rules.is_empty());
        assert!(rules.iter().all(|r| r.layer.is_v6()));
        assert!(rules.iter().any(|r| r.action == Action::Block && r.conds.is_empty()));
    }

    #[test]
    fn allow_lan_adds_private_ranges() {
        let rules = plan(&cfg(Protection { kill_switch: true, allow_lan: true, ..Default::default() }));
        assert!(rules
            .iter()
            .any(|r| r.conds == vec![Cond::RemoteV4(Ipv4Addr::new(192, 168, 0, 0), 16)]));
    }
}
