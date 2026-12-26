//! Временный исходящий фильтр. Никаких постоянных правил или изменений
//! параметров брандмауэра. Жизнью сеанса WFP управляет рабочий поток клиента.
use super::*;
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

pub(super) struct NetworkLock(HANDLE);
impl Drop for NetworkLock {
    fn drop(&mut self) {
        // Владение открытым дескриптором уникально. Закрытие удаляет фильтры
        // даже при незавершённой транзакции.
        unsafe {
            FwpmEngineClose0(self.0);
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
        let mut luid = NET_LUID_LH::default();
        let mut app_id = null_mut();
        let mut key = [0; 16];
        getrandom::fill(&mut key)
            .ok()
            .context("Не удалось создать идентификатор фильтра.")?;
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128(u128::from_le_bytes(key)),
            displayData: display,
            weight: 0x5000,
            ..Default::default()
        };
        // Все строки UTF-16 завершены нулём. Параметры, LUID и буфер AppId живы
        // до конца синхронных вызовов. WFP копирует условия при добавлении.
        unsafe {
            check(ConvertInterfaceAliasToLuid(
                name("VIP-VPN").as_ptr(),
                &mut luid,
            ))?;
            check(FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id))?;
            let application = Application(app_id);
            check(FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &session,
                &mut handle,
            ))?;
            let lock = Self(handle);
            check(FwpmTransactionBegin0(handle, 0))?;
            check(FwpmSubLayerAdd0(handle, &sub, null_mut()))?;
            for (layer, dhcp) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, 68u16),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, 546),
            ] {
                let add =
                    |weight: u8, action, conditions: &mut [FWPM_FILTER_CONDITION0]| -> Result<()> {
                        let filter = FWPM_FILTER0 {
                            displayData: display,
                            layerKey: layer,
                            subLayerKey: sub.subLayerKey,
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
                        check(FwpmFilterAdd0(handle, &filter, null_mut(), null_mut()))
                    };
                // Разрешения действуют только в собственном подслое и не
                // отменяют запреты Windows Defender или чужих фильтров.
                add(
                    14,
                    FWP_ACTION_PERMIT,
                    &mut [condition(
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_BYTE_BLOB_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteBlob: application.0,
                        },
                    )],
                )?;
                add(
                    13,
                    FWP_ACTION_PERMIT,
                    &mut [condition(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_UINT64,
                        FWP_CONDITION_VALUE0_0 {
                            uint64: &mut luid.Value,
                        },
                    )],
                )?;
                let mut local = condition(
                    FWPM_CONDITION_FLAGS,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                );
                local.matchType = FWP_MATCH_FLAGS_ALL_SET;
                add(12, FWP_ACTION_PERMIT, &mut [local])?;
                add(
                    11,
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
                            FWP_CONDITION_VALUE0_0 { uint16: dhcp },
                        ),
                        condition(
                            FWPM_CONDITION_IP_REMOTE_PORT,
                            FWP_UINT16,
                            FWP_CONDITION_VALUE0_0 {
                                uint16: if dhcp == 68 { 67 } else { 547 },
                            },
                        ),
                    ],
                )?;
                if dhcp == 546 {
                    // Служебное обнаружение IPv6-маршрутизаторов и соседей.
                    for kind in 133..=136 {
                        add(
                            10,
                            FWP_ACTION_PERMIT,
                            &mut [
                                condition(
                                    FWPM_CONDITION_IP_PROTOCOL,
                                    FWP_UINT8,
                                    FWP_CONDITION_VALUE0_0 { uint8: 58 },
                                ),
                                condition(
                                    FWPM_CONDITION_IP_LOCAL_PORT,
                                    FWP_UINT16,
                                    FWP_CONDITION_VALUE0_0 { uint16: kind },
                                ),
                            ],
                        )?;
                    }
                }
                add(1, FWP_ACTION_BLOCK, &mut [])?;
            }
            check(FwpmTransactionCommit0(handle))?;
            Ok(lock)
        }
    }
}
