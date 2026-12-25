use std::ffi::c_void;
use std::ptr;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0, FWP_ACTION_BLOCK,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_DATA_TYPE, FWP_MATCH_EQUAL, FWP_UINT8,
    FWPM_CONDITION_ALE_APP_ID, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAGS, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_SUBLAYER0,
};

// Unique SubLayer GUID for HoneyShield WFP rules
const HONEYSHIELD_SUBLAYER_GUID: GUID = GUID::from_u128(0x7a4e8c91_3b2d_4f19_9a88_1234567890ab);
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFFFFFF;

struct WfpEngineGuard(HANDLE);

impl Drop for WfpEngineGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
}

fn open_wfp_engine() -> Result<WfpEngineGuard, String> {
    let mut engine = HANDLE::default();
    let status = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_DEFAULT, None, None, &mut engine) };
    if status != 0 {
        return Err(format!("FwpmEngineOpen0 error: 0x{status:08X} (требуются права администратора)"));
    }
    let guard = WfpEngineGuard(engine);
    ensure_sublayer(guard.0)?;
    Ok(guard)
}

fn ensure_sublayer(engine: HANDLE) -> Result<(), String> {
    let mut existing: *mut FWPM_SUBLAYER0 = ptr::null_mut();
    let status = unsafe { FwpmSubLayerGetByKey0(engine, &HONEYSHIELD_SUBLAYER_GUID, &mut existing) };
    if status == 0 && !existing.is_null() {
        unsafe {
            FwpmFreeMemory0(&mut (existing as *mut c_void));
        }
        return Ok(());
    }

    let mut name_w: Vec<u16> = "HoneyShield WFP Blocker".encode_utf16().chain(Some(0)).collect();
    let mut desc_w: Vec<u16> = "Instant network isolation for processes caught on decoys"
        .encode_utf16()
        .chain(Some(0))
        .collect();

    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: HONEYSHIELD_SUBLAYER_GUID,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR(desc_w.as_mut_ptr()),
        },
        flags: 0,
        providerKey: ptr::null_mut(),
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: ptr::null_mut(),
        },
        weight: 0xFFFF,
    };

    let add_status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
    if add_status != 0 {
        return Err(format!("FwpmSubLayerAdd0 error: 0x{add_status:08X}"));
    }
    Ok(())
}

pub fn block_app_network(exe_path: &str) -> Result<Vec<u64>, String> {
    let engine = open_wfp_engine()?;
    let path_w: Vec<u16> = exe_path.encode_utf16().chain(Some(0)).collect();
    let mut app_id_ptr: *mut FWP_BYTE_BLOB = ptr::null_mut();

    let app_status = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path_w.as_ptr()), &mut app_id_ptr) };
    if app_status != 0 || app_id_ptr.is_null() {
        return Err(format!("FwpmGetAppIdFromFileName0 error: 0x{app_status:08X}"));
    }

    let mut filter_ids = Vec::new();
    let layers = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];

    for (idx, layer_key) in layers.iter().enumerate() {
        let mut name_w: Vec<u16> = format!("HoneyShield Block v{}", if idx == 0 { 4 } else { 6 })
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut desc_w: Vec<u16> = format!("Blocked by HoneyShield: {exe_path}")
            .encode_utf16()
            .chain(Some(0))
            .collect();

        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: Default::default(),
        };
        condition.conditionValue.r#type = FWP_DATA_TYPE(FWP_BYTE_BLOB_TYPE.0);
        condition.conditionValue.Anonymous.byteBlob = app_id_ptr;

        let filter_key = match GUID::new() {
            Ok(g) => g,
            Err(_) => continue,
        };

        let mut filter = FWPM_FILTER0 {
            filterKey: filter_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            flags: FWPM_FILTER_FLAGS(0),
            providerKey: ptr::null_mut(),
            providerData: FWP_BYTE_BLOB::default(),
            layerKey: *layer_key,
            subLayerKey: HONEYSHIELD_SUBLAYER_GUID,
            weight: Default::default(),
            numFilterConditions: 1,
            filterCondition: &mut condition,
            action: Default::default(),
            Anonymous: Default::default(),
            reserved: ptr::null_mut(),
            filterId: 0,
            effectiveWeight: Default::default(),
        };
        filter.weight.r#type = FWP_DATA_TYPE(FWP_UINT8.0);
        filter.weight.Anonymous.uint8 = 15;
        filter.action.r#type = FWP_ACTION_BLOCK;

        let mut filter_id: u64 = 0;
        let add_status = unsafe { FwpmFilterAdd0(engine.0, &filter, None, Some(&mut filter_id)) };
        if add_status == 0 {
            filter_ids.push(filter_id);
        }
    }

    unsafe {
        FwpmFreeMemory0(&mut (app_id_ptr as *mut c_void));
    }

    if filter_ids.is_empty() {
        return Err("Не удалось добавить WFP-фильтры блокировки".to_string());
    }

    Ok(filter_ids)
}

pub fn unblock_app_network(filter_ids: &[u64]) -> Result<(), String> {
    if filter_ids.is_empty() {
        return Ok(());
    }
    let engine = open_wfp_engine()?;
    for &fid in filter_ids {
        unsafe {
            let _ = FwpmFilterDeleteById0(engine.0, fid);
        }
    }
    Ok(())
}
