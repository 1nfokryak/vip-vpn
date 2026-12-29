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
    (Ipv4Addr::new(100, 64, 0, 0), 10),
];

const DHCPV6_REMOTES: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2), 128),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
];

const NDP_REMOTES: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::UNSPECIFIED, 128),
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

fn build_pre_tun_specs() -> Vec<FilterSpec> {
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

fn build_tun_specs() -> Vec<FilterSpec> {
    LayerKind::ALL
        .into_iter()
        .map(|layer| FilterSpec {
            layer,
            weight: 13,
            removable_on_lockdown: true,
            kind: RuleKind::TunLuidPermit,
        })
        .collect()
}

#[cfg(test)]
fn build_filter_specs() -> Vec<FilterSpec> {
    let mut specs = build_pre_tun_specs();
    specs.extend(build_tun_specs());
    specs
}

pub(super) struct NetworkLock {
    engine: HANDLE,
    sublayer_key: GUID,
    app_ids: Vec<u64>,
    tun_ids: Vec<u64>,
    // AppId в WFP привязан к пути. Удерживаем проверенный файл от подмены
    // до закрытия сеанса, в том числе если отзыв разрешений вернул ошибку.
    _core_file: File,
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

fn display_title() -> Vec<u16> {
    "VIP VPN by mistmanager".encode_utf16().chain([0]).collect()
}

fn display_data(title: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: title.as_mut_ptr(),
        description: null_mut(),
    }
}

fn lookup_tun_luid(alias: &str) -> Result<NET_LUID_LH> {
    let wide: Vec<u16> = alias.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    let mut last = 0u32;
    for attempt in 0..20 {
        last = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if last == 0 {
            return Ok(luid);
        }
        if attempt < 19 {
            thread::sleep(D::from_millis(100));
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

unsafe fn add_spec(
    handle: HANDLE,
    display: FWPM_DISPLAY_DATA0,
    sublayer_key: GUID,
    spec: &FilterSpec,
    app_id: Option<*mut FWP_BYTE_BLOB>,
    luid_value: Option<&mut u64>,
) -> Result<u64> {
    let layer_key = spec.layer.guid();
    match spec.kind {
        RuleKind::AppPermit => {
            let blob = app_id.context("Не передан идентификатор приложения для WFP.")?;
            add_filter(
                handle,
                display,
                sublayer_key,
                layer_key,
                spec.weight,
                FWP_ACTION_PERMIT,
                &mut [condition(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                )],
            )
        }
        RuleKind::TunLuidPermit => {
            let luid = luid_value.context("Не передан LUID интерфейса TUN для WFP.")?;
            add_filter(
                handle,
                display,
                sublayer_key,
                layer_key,
                spec.weight,
                FWP_ACTION_PERMIT,
                &mut [condition(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 { uint64: luid },
                )],
            )
        }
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
                sublayer_key,
                layer_key,
                spec.weight,
                FWP_ACTION_PERMIT,
                &mut [local],
            )
        }
        RuleKind::LoopbackV4Permit => {
            let mut mask = v4_addr_mask(Ipv4Addr::new(127, 0, 0, 0), 8);
            add_filter(
                handle,
                display,
                sublayer_key,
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
            )
        }
        RuleKind::LoopbackV6Permit => {
            let mut mask = v6_addr_mask(Ipv6Addr::LOCALHOST, 128);
            add_filter(
                handle,
                display,
                sublayer_key,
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
            )
        }
        RuleKind::DhcpV4Permit { remote: (ip, pfx) } => {
            let mut mask = v4_addr_mask(ip, pfx);
            add_filter(
                handle,
                display,
                sublayer_key,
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
            )
        }
        RuleKind::DhcpV6Permit { remote: (ip, pfx) } => {
            let mut mask = v6_addr_mask(ip, pfx);
            add_filter(
                handle,
                display,
                sublayer_key,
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
            )
        }
        RuleKind::NdpPermit {
            icmp_type,
            remote: (ip, pfx),
        } => {
            let mut mask = v6_addr_mask(ip, pfx);
            add_filter(
                handle,
                display,
                sublayer_key,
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
            )
        }
        RuleKind::BlockAll => add_filter(
            handle,
            display,
            sublayer_key,
            layer_key,
            spec.weight,
            FWP_ACTION_BLOCK,
            &mut [],
        ),
    }
}

impl NetworkLock {
    /// Первая фаза фильтра: до запуска sing-box в режиме TUN блокируем весь
    /// трафик кроме самого ядра, loopback, DHCP и NDP.
    pub fn install_pre_tun(core: &VerifiedCore) -> Result<Self> {
        let file = core.handle.try_clone()?;
        let path: Vec<u16> = core.path.as_os_str().encode_wide().chain([0]).collect();
        let mut title = display_title();
        let display = display_data(&mut title);
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 3000,
            displayData: display,
            ..Default::default()
        };
        let mut handle = null_mut();
        let mut app_id = null_mut();
        let mut key = [0; 16];
        getrandom::fill(&mut key)
            .ok()
            .context("Не удалось создать идентификатор фильтра.")?;
        let sublayer_key = GUID::from_u128(u128::from_le_bytes(key));
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: sublayer_key,
            displayData: display,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        let specs = build_pre_tun_specs();
        // Все строки UTF-16 завершены нулём. Параметры, маски и буфер AppId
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
                sublayer_key,
                app_ids: Vec::new(),
                tun_ids: Vec::new(),
                _core_file: file,
            };
            check(FwpmTransactionBegin0(handle, 0))?;
            let result = (|| -> Result<()> {
                check(FwpmSubLayerAdd0(handle, &sub, null_mut()))?;
                for spec in &specs {
                    let id = add_spec(
                        handle,
                        display,
                        sublayer_key,
                        spec,
                        Some(application.0),
                        None,
                    )?;
                    if spec.kind == RuleKind::AppPermit {
                        lock.app_ids.push(id);
                    }
                }
                check(FwpmTransactionCommit0(handle))?;
                Ok(())
            })();
            if let Err(err) = result {
                let _ = FwpmTransactionAbort0(handle);
                return Err(err);
            }
            Ok(lock)
        }
    }

    /// Вторая фаза фильтра: после появления интерфейса TUN разрешаем трафик
    /// через его LUID, заменяя прежние правила TUN при переподключении.
    pub fn attach_tun(&mut self, alias: &str) -> Result<()> {
        let mut luid = lookup_tun_luid(alias)?;
        let mut title = display_title();
        let display = display_data(&mut title);
        let specs = build_tun_specs();
        let mut new_ids = Vec::with_capacity(specs.len());
        // Буфер имени и значение LUID живы до конца синхронных вызовов WFP.
        unsafe {
            check(FwpmTransactionBegin0(self.engine, 0))?;
            let result = (|| -> Result<()> {
                for &id in &self.tun_ids {
                    check(FwpmFilterDeleteById0(self.engine, id))?;
                }
                for spec in &specs {
                    let id = add_spec(
                        self.engine,
                        display,
                        self.sublayer_key,
                        spec,
                        None,
                        Some(&mut luid.Value),
                    )?;
                    new_ids.push(id);
                }
                check(FwpmTransactionCommit0(self.engine))?;
                Ok(())
            })();
            if result.is_err() {
                let _ = FwpmTransactionAbort0(self.engine);
                return result;
            }
        }
        self.tun_ids = new_ids;
        Ok(())
    }

    /// Возврат к первой фазе для повторного запуска, без открытия внешней сети.
    pub fn detach_tun(&mut self) -> Result<()> {
        self.revoke(false)
    }

    /// Строгая блокировка при падении ядра: удаляем разрешения для sing-box.exe
    /// и мёртвого TUN-адаптера. Остаются только loopback, DHCP и link-local NDP.
    pub fn lock_down(&mut self) -> Result<()> {
        self.revoke(true)
    }

    fn revoke(&mut self, remove_app: bool) -> Result<()> {
        let apps: &[u64] = if remove_app { &self.app_ids } else { &[] };
        if apps.is_empty() && self.tun_ids.is_empty() {
            return Ok(());
        }
        unsafe {
            check(FwpmTransactionBegin0(self.engine, 0))?;
            let result = (|| -> Result<()> {
                for &id in apps.iter().chain(self.tun_ids.iter()) {
                    check(FwpmFilterDeleteById0(self.engine, id))?;
                }
                check(FwpmTransactionCommit0(self.engine))?;
                Ok(())
            })();
            if result.is_err() {
                let _ = FwpmTransactionAbort0(self.engine);
                return result;
            }
            if remove_app {
                self.app_ids.clear();
            }
            self.tun_ids.clear();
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

    #[test]
    fn pre_tun_and_tun_specs_are_split_and_include_cgnat_and_dad() {
        let pre = build_pre_tun_specs();
        let tun = build_tun_specs();
        assert_eq!(
            pre.iter()
                .filter(|s| s.kind == RuleKind::TunLuidPermit)
                .count(),
            0
        );
        assert_eq!(
            pre.iter()
                .filter(|s| s.kind == RuleKind::AppPermit && s.removable_on_lockdown)
                .count(),
            4
        );
        assert_eq!(tun.len(), 4);
        for layer in LayerKind::ALL {
            assert!(tun.iter().any(|s| s.layer == layer
                && s.kind == RuleKind::TunLuidPermit
                && s.weight == 13
                && s.removable_on_lockdown));
        }
        assert!(DHCPV4_REMOTES.contains(&(Ipv4Addr::new(100, 64, 0, 0), 10)));
        assert!(NDP_REMOTES.contains(&(Ipv6Addr::UNSPECIFIED, 128)));
    }
}
