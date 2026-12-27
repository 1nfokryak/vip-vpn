//! Временный входящий и исходящий фильтр WFP. Никаких постоянных правил или
//! изменений параметров брандмауэра. Жизнью сеанса управляет рабочий поток клиента.
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use windows_sys::{
    core::GUID,
    Win32::{
        NetworkManagement::{
            IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

const SUBLAYER_WEIGHT: u16 = 0xFFFF;

// В Windows SDK (fwpmu.h:1720, 1731) FWPM_CONDITION_ICMP_TYPE и FWPM_CONDITION_ICMP_CODE
// определены как псевдонимы GUID для FWPM_CONDITION_IP_LOCAL_PORT и FWPM_CONDITION_IP_REMOTE_PORT.
const FWPM_CONDITION_ICMP_TYPE: GUID = FWPM_CONDITION_IP_LOCAL_PORT;
const FWPM_CONDITION_ICMP_CODE: GUID = FWPM_CONDITION_IP_REMOTE_PORT;

const DHCPV4_REMOTES: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(255, 255, 255, 255), 32),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
];

const DHCPV6_REMOTES: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2), 128),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
];

const NDP_REMOTES: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16),
];

fn v4_addr_mask(ip: Ipv4Addr, prefix: u8) -> FWP_V4_ADDR_AND_MASK {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    // WFP ожидает адрес и маску IPv4 в порядке байтов хоста.
    FWP_V4_ADDR_AND_MASK {
        addr: u32::from(ip),
        mask,
    }
}

fn v6_addr_mask(ip: Ipv6Addr, prefix: u8) -> FWP_V6_ADDR_AND_MASK {
    FWP_V6_ADDR_AND_MASK {
        addr: ip.octets(),
        prefixLength: prefix,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LayerKind {
    ConnectV4,
    ConnectV6,
    RecvAcceptV4,
    RecvAcceptV6,
}

impl LayerKind {
    const ALL: [Self; 4] = [
        Self::ConnectV4,
        Self::ConnectV6,
        Self::RecvAcceptV4,
        Self::RecvAcceptV6,
    ];

    fn guid(self) -> GUID {
        match self {
            Self::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Self::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Self::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Self::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    fn is_v4(self) -> bool {
        matches!(self, Self::ConnectV4 | Self::RecvAcceptV4)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RuleKind {
    AppPermit,
    TunLuidPermit,
    LoopbackFlagPermit,
    LoopbackV4Permit,
    LoopbackV6Permit,
    DhcpV4Permit {
        remote: (Ipv4Addr, u8),
    },
    DhcpV6Permit {
        remote: (Ipv6Addr, u8),
    },
    NdpPermit {
        icmp_type: u16,
        remote: (Ipv6Addr, u8),
    },
    BlockAll,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FilterSpec {
    layer: LayerKind,
    weight: u8,
    removable_on_lockdown: bool,
    kind: RuleKind,
}

fn build_filter_specs() -> Vec<FilterSpec> {
    let mut specs = Vec::new();
    for layer in LayerKind::ALL {
        specs.push(FilterSpec {
            layer,
            weight: 14,
            removable_on_lockdown: true,
            kind: RuleKind::AppPermit,
        });
        specs.push(FilterSpec {
            layer,
            weight: 13,
            removable_on_lockdown: true,
            kind: RuleKind::TunLuidPermit,
        });
        specs.push(FilterSpec {
            layer,
            weight: 12,
            removable_on_lockdown: false,
            kind: RuleKind::LoopbackFlagPermit,
        });
        if layer.is_v4() {
            specs.push(FilterSpec {
                layer,
                weight: 12,
                removable_on_lockdown: false,
                kind: RuleKind::LoopbackV4Permit,
            });
            for &remote in DHCPV4_REMOTES {
                specs.push(FilterSpec {
                    layer,
                    weight: 11,
                    removable_on_lockdown: false,
                    kind: RuleKind::DhcpV4Permit { remote },
                });
            }
        } else {
            specs.push(FilterSpec {
                layer,
                weight: 12,
                removable_on_lockdown: false,
                kind: RuleKind::LoopbackV6Permit,
            });
            for &remote in DHCPV6_REMOTES {
                specs.push(FilterSpec {
                    layer,
                    weight: 11,
                    removable_on_lockdown: false,
                    kind: RuleKind::DhcpV6Permit { remote },
                });
            }
            // Служебное обнаружение IPv6-маршрутизаторов и соседей.
            for icmp_type in 133u16..=136 {
                for &remote in NDP_REMOTES {
                    specs.push(FilterSpec {
                        layer,
                        weight: 10,
                        removable_on_lockdown: false,
                        kind: RuleKind::NdpPermit { icmp_type, remote },
                    });
                }
            }
        }
        specs.push(FilterSpec {
            layer,
            weight: 1,
            removable_on_lockdown: false,
            kind: RuleKind::BlockAll,
        });
    }
    specs
}

pub(super) struct NetworkLock {
    engine: HANDLE,
    dynamic_ids: Vec<u64>,
}

impl Drop for NetworkLock {
    fn drop(&mut self) {
        // Владение открытым дескриптором уникально. Закрытие удаляет динамические
        // фильтры даже при незавершённой транзакции.
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

struct Application(*mut FWP_BYTE_BLOB);
impl Drop for Application {
    fn drop(&mut self) {
        // Память выделена FwpmGetAppIdFromFileName0, освобождается ровно один раз.
        unsafe {
            FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast());
        }
    }
}

fn check(code: u32) -> Result<()> {
    ensure!(
        code == 0,
        "Windows не применила блокировку сети (код {code:#x})."
    );
    Ok(())
}

fn condition(
    key: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

fn lookup_tun_luid(alias: &str) -> Result<NET_LUID_LH> {
    let wide: Vec<u16> = alias.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    let mut last = 0u32;
    for attempt in 0..10 {
        last = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if last == 0 {
            return Ok(luid);
        }
        if attempt < 9 {
            thread::sleep(D::from_millis(50));
        }
    }
    check(last)?;
    Ok(luid)
}

unsafe fn add_filter(
    handle: HANDLE,
    display: FWPM_DISPLAY_DATA0,
    sublayer_key: GUID,
    layer_key: GUID,
    weight: u8,
    action: FWP_ACTION_TYPE,
    conditions: &mut [FWPM_FILTER_CONDITION0],
) -> Result<u64> {
    let filter = FWPM_FILTER0 {
        displayData: display,
        layerKey: layer_key,
        subLayerKey: sublayer_key,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: weight },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: if conditions.is_empty() {
            null_mut()
        } else {
            conditions.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: action,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut id = 0u64;
    check(FwpmFilterAdd0(handle, &filter, null_mut(), &mut id))?;
    Ok(id)
}

impl NetworkLock {
    pub fn install(exe: &std::path::Path) -> Result<Self> {
        let path: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
        let name = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut title = name("VIP VPN by mistmanager");
        let display = FWPM_DISPLAY_DATA0 {
            name: title.as_mut_ptr(),
            description: null_mut(),
        };
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 3000,
            displayData: display,
            ..Default::default()
        };
        let mut handle = null_mut();
        let mut luid = lookup_tun_luid("VIP-VPN")?;
        let mut app_id = null_mut();
        let mut key = [0; 16];
        getrandom::fill(&mut key)
            .ok()
            .context("Не удалось создать идентификатор фильтра.")?;
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128(u128::from_le_bytes(key)),
            displayData: display,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        let specs = build_filter_specs();
        // Все строки UTF-16 завершены нулём. Параметры, LUID, маски и буфер AppId
        // живы до конца синхронных вызовов. WFP копирует условия при добавлении.
        unsafe {
            check(FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id))?;
            let application = Application(app_id);
            check(FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &session,
                &mut handle,
            ))?;
            let mut lock = Self {
                engine: handle,
                dynamic_ids: Vec::new(),
            };
            check(FwpmTransactionBegin0(handle, 0))?;
            check(FwpmSubLayerAdd0(handle, &sub, null_mut()))?;
            for spec in &specs {
                let layer_key = spec.layer.guid();
                let id = match spec.kind {
                    RuleKind::AppPermit => add_filter(
                        handle,
                        display,
                        sub.subLayerKey,
                        layer_key,
                        spec.weight,
                        FWP_ACTION_PERMIT,
                        &mut [condition(
                            FWPM_CONDITION_ALE_APP_ID,
                            FWP_BYTE_BLOB_TYPE,
                            FWP_CONDITION_VALUE0_0 {
                                byteBlob: application.0,
                            },
                        )],
                    )?,
                    RuleKind::TunLuidPermit => add_filter(
                        handle,
                        display,
                        sub.subLayerKey,
                        layer_key,
                        spec.weight,
                        FWP_ACTION_PERMIT,
                        &mut [condition(
                            FWPM_CONDITION_IP_LOCAL_INTERFACE,
                            FWP_UINT64,
                            FWP_CONDITION_VALUE0_0 {
                                uint64: &mut luid.Value,
                            },
                        )],
                    )?,
                    RuleKind::LoopbackFlagPermit => {
                        let mut local = condition(
                            FWPM_CONDITION_FLAGS,
                            FWP_UINT32,
                            FWP_CONDITION_VALUE0_0 {
                                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                            },
                        );
                        local.matchType = FWP_MATCH_FLAGS_ALL_SET;
                        add_filter(
                            handle,
                            display,
                            sub.subLayerKey,
                            layer_key,
                            spec.weight,
                            FWP_ACTION_PERMIT,
                            &mut [local],
                        )?
                    }
                    RuleKind::LoopbackV4Permit => {
                        let mut mask = v4_addr_mask(Ipv4Addr::new(127, 0, 0, 0), 8);
                        add_filter(
                            handle,
                            display,
                            sub.subLayerKey,
                            layer_key,
                            spec.weight,
                            FWP_ACTION_PERMIT,
                            &mut [condition(
                                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                FWP_V4_ADDR_MASK,
                                FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: &mut mask,
                                },
                            )],
                        )?
                    }
                    RuleKind::LoopbackV6Permit => {
                        let mut mask = v6_addr_mask(Ipv6Addr::LOCALHOST, 128);
                        add_filter(
                            handle,
                            display,
                            sub.subLayerKey,
                            layer_key,
                            spec.weight,
                            FWP_ACTION_PERMIT,
                            &mut [condition(
                                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                FWP_V6_ADDR_MASK,
                                FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: &mut mask,
                                },
                            )],
                        )?
                    }
                    RuleKind::DhcpV4Permit { remote: (ip, pfx) } => {
                        let mut mask = v4_addr_mask(ip, pfx);
                        add_filter(
                            handle,
                            display,
                            sub.subLayerKey,
                            layer_key,
                            spec.weight,
                            FWP_ACTION_PERMIT,
                            &mut [
                                condition(
                                    FWPM_CONDITION_IP_PROTOCOL,
                                    FWP_UINT8,
                                    FWP_CONDITION_VALUE0_0 { uint8: 17 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_LOCAL_PORT,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: 68 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_REMOTE_PORT,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: 67 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    FWP_V4_ADDR_MASK,
                                    FWP_CONDITION_VALUE0_0 {
                                        v4AddrMask: &mut mask,
                                    },
                                ),
                            ],
                        )?
                    }
                    RuleKind::DhcpV6Permit { remote: (ip, pfx) } => {
                        let mut mask = v6_addr_mask(ip, pfx);
                        add_filter(
                            handle,
                            display,
                            sub.subLayerKey,
                            layer_key,
                            spec.weight,
                            FWP_ACTION_PERMIT,
                            &mut [
                                condition(
                                    FWPM_CONDITION_IP_PROTOCOL,
                                    FWP_UINT8,
                                    FWP_CONDITION_VALUE0_0 { uint8: 17 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_LOCAL_PORT,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: 546 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_REMOTE_PORT,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: 547 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    FWP_V6_ADDR_MASK,
                                    FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut mask,
                                    },
                                ),
                            ],
                        )?
                    }
                    RuleKind::NdpPermit {
                        icmp_type,
                        remote: (ip, pfx),
                    } => {
                        let mut mask = v6_addr_mask(ip, pfx);
                        add_filter(
                            handle,
                            display,
                            sub.subLayerKey,
                            layer_key,
                            spec.weight,
                            FWP_ACTION_PERMIT,
                            &mut [
                                condition(
                                    FWPM_CONDITION_IP_PROTOCOL,
                                    FWP_UINT8,
                                    FWP_CONDITION_VALUE0_0 { uint8: 58 },
                                ),
                                condition(
                                    FWPM_CONDITION_ICMP_TYPE,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: icmp_type },
                                ),
                                condition(
                                    FWPM_CONDITION_ICMP_CODE,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: 0 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    FWP_V6_ADDR_MASK,
                                    FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut mask,
                                    },
                                ),
                            ],
                        )?
                    }
                    RuleKind::BlockAll => add_filter(
                        handle,
                        display,
                        sub.subLayerKey,
                        layer_key,
                        spec.weight,
                        FWP_ACTION_BLOCK,
                        &mut [],
                    )?,
                };
                if spec.removable_on_lockdown {
                    lock.dynamic_ids.push(id);
                }
            }
            check(FwpmTransactionCommit0(handle))?;
            Ok(lock)
        }
    }

    /// Строгая блокировка при падении ядра: удаляем разрешения для sing-box.exe
    /// и мёртвого TUN-адаптера. Остаются только loopback, DHCP и link-local NDP.
    pub fn lock_down(&mut self) -> Result<()> {
        if self.dynamic_ids.is_empty() {
            return Ok(());
        }
        unsafe {
            check(FwpmTransactionBegin0(self.engine, 0))?;
            let result = (|| -> Result<()> {
                for &id in &self.dynamic_ids {
                    check(FwpmFilterDeleteById0(self.engine, id))?;
                }
                check(FwpmTransactionCommit0(self.engine))?;
                Ok(())
            })();
            if result.is_err() {
                let _ = FwpmTransactionAbort0(self.engine);
                return result;
            }
            self.dynamic_ids.clear();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sublayer_weight_and_layers_cover_outbound_and_inbound() {
        assert_eq!(SUBLAYER_WEIGHT, 0xFFFF);
        let specs = build_filter_specs();
        for layer in LayerKind::ALL {
            let layer_specs: Vec<_> = specs.iter().filter(|s| s.layer == layer).collect();
            assert!(layer_specs.iter().any(|s| s.kind == RuleKind::BlockAll
                && s.weight == 1
                && !s.removable_on_lockdown));
            assert!(layer_specs
                .iter()
                .any(|s| s.kind == RuleKind::AppPermit && s.removable_on_lockdown));
            assert!(layer_specs
                .iter()
                .any(|s| s.kind == RuleKind::TunLuidPermit && s.removable_on_lockdown));
            assert!(layer_specs
                .iter()
                .any(|s| s.kind == RuleKind::LoopbackFlagPermit && !s.removable_on_lockdown));
            if layer.is_v4() {
                assert!(layer_specs
                    .iter()
                    .any(|s| s.kind == RuleKind::LoopbackV4Permit && !s.removable_on_lockdown));
            } else {
                assert!(layer_specs
                    .iter()
                    .any(|s| s.kind == RuleKind::LoopbackV6Permit && !s.removable_on_lockdown));
            }
        }
        let removable = specs.iter().filter(|s| s.removable_on_lockdown).count();
        assert_eq!(removable, 8);
    }

    fn guid_bytes(g: &GUID) -> ([u8; 4], [u8; 2], [u8; 2], [u8; 8]) {
        (
            g.data1.to_ne_bytes(),
            g.data2.to_ne_bytes(),
            g.data3.to_ne_bytes(),
            g.data4,
        )
    }

    #[test]
    fn dhcp_and_ndp_rules_restrict_remote_addresses_and_icmp_conditions() {
        assert_eq!(
            guid_bytes(&FWPM_CONDITION_ICMP_TYPE),
            guid_bytes(&FWPM_CONDITION_IP_LOCAL_PORT)
        );
        assert_eq!(
            guid_bytes(&FWPM_CONDITION_ICMP_CODE),
            guid_bytes(&FWPM_CONDITION_IP_REMOTE_PORT)
        );
        let specs = build_filter_specs();
        for layer in [LayerKind::ConnectV4, LayerKind::RecvAcceptV4] {
            let remotes: Vec<_> = specs
                .iter()
                .filter(|s| s.layer == layer)
                .filter_map(|s| match s.kind {
                    RuleKind::DhcpV4Permit { remote } => Some(remote),
                    _ => None,
                })
                .collect();
            assert_eq!(remotes, DHCPV4_REMOTES);
        }
        for layer in [LayerKind::ConnectV6, LayerKind::RecvAcceptV6] {
            let dhcp: Vec<_> = specs
                .iter()
                .filter(|s| s.layer == layer)
                .filter_map(|s| match s.kind {
                    RuleKind::DhcpV6Permit { remote } => Some(remote),
                    _ => None,
                })
                .collect();
            assert_eq!(dhcp, DHCPV6_REMOTES);
            let ndp: Vec<_> = specs
                .iter()
                .filter(|s| s.layer == layer)
                .filter_map(|s| match s.kind {
                    RuleKind::NdpPermit { icmp_type, remote } => Some((icmp_type, remote)),
                    _ => None,
                })
                .collect();
            assert_eq!(ndp.len(), 4 * NDP_REMOTES.len());
            for kind in 133u16..=136 {
                for &remote in NDP_REMOTES {
                    assert!(ndp.contains(&(kind, remote)));
                }
            }
        }
        let v4 = v4_addr_mask(Ipv4Addr::new(10, 0, 0, 0), 8);
        assert_eq!(v4.addr, 0x0a00_0000);
        assert_eq!(v4.mask, 0xff00_0000);
        let bcast = v4_addr_mask(Ipv4Addr::new(255, 255, 255, 255), 32);
        assert_eq!(bcast.addr, 0xffff_ffff);
        assert_eq!(bcast.mask, 0xffff_ffff);
        let v6 = v6_addr_mask(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
        assert_eq!(v6.addr[..2], [0xfe, 0x80]);
        assert_eq!(v6.prefixLength, 10);
    }
}
