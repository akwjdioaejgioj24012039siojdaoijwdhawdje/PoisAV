//! Windows' snapshots through WMI (`Win32_ShadowCopy`), which works on every edition.
//! Windows Home has the snapshots too, only no command to take one.

use std::path::{Path, PathBuf};

use windows::core::{w, BSTR, HSTRING, PCWSTR};
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumeNameForVolumeMountPointW};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, IWbemServices, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WBEM_INFINITE,
};

use crate::{Snapshot, Snapshots};

/// The snapshots of this computer. Needs administrator rights.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsSnapshots;

/// COM on this thread, for as long as this lives.
struct Com(bool);

impl Com {
    fn start() -> Result<Com, String> {
        // SAFETY: balanced by CoUninitialize in drop when it succeeded.
        let r = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if r == RPC_E_CHANGED_MODE {
            return Ok(Com(false)); // already set up another way, which works too
        }
        r.ok().map_err(text)?;
        Ok(Com(true))
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: pairs with the successful CoInitializeEx in `start`.
            unsafe { CoUninitialize() }
        }
    }
}

fn text(e: windows::core::Error) -> String {
    format!("{} ({:#010x})", e.message(), e.code().0)
}

/// Dropped in this order: the connection first, then COM.
struct Wmi {
    services: IWbemServices,
    _com: Com,
}

impl Wmi {
    fn connect() -> Result<Wmi, String> {
        let com = Com::start()?;
        // SAFETY: COM is initialised on this thread; all arguments are live.
        let services = unsafe {
            let locator: IWbemLocator =
                CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).map_err(text)?;
            let none = BSTR::new();
            let services = locator
                .ConnectServer(
                    &BSTR::from(r"ROOT\CIMV2"),
                    &none,
                    &none,
                    &none,
                    0,
                    &none,
                    None,
                )
                .map_err(text)?;
            CoSetProxyBlanket(
                &services,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
            .map_err(text)?;
            services
        };
        Ok(Wmi {
            services,
            _com: com,
        })
    }

    fn query(&self, query: &str) -> Result<Vec<IWbemClassObject>, String> {
        let mut all = Vec::new();
        // SAFETY: the connection is live; `Next` fills at most the one slot given.
        unsafe {
            let rows = self
                .services
                .ExecQuery(
                    &BSTR::from("WQL"),
                    &BSTR::from(query),
                    WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                    None,
                )
                .map_err(text)?;
            CoSetProxyBlanket(
                &rows,
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
            .map_err(text)?;
            loop {
                let mut row = [None];
                let mut n = 0;
                rows.Next(WBEM_INFINITE, &mut row, &mut n)
                    .ok()
                    .map_err(text)?;
                match row {
                    [Some(object)] if n == 1 => all.push(object),
                    _ => return Ok(all),
                }
            }
        }
    }
}

fn get(object: &IWbemClassObject, name: PCWSTR) -> Result<VARIANT, String> {
    let mut value = VARIANT::default();
    // SAFETY: `value` is an initialised VARIANT that `Get` overwrites.
    unsafe { object.Get(name, 0, &mut value, None, None) }.map_err(text)?;
    Ok(value)
}

fn get_text(object: &IWbemClassObject, name: PCWSTR) -> Result<String, String> {
    let value = get(object, name)?;
    BSTR::try_from(&value).map(|b| b.to_string()).map_err(text)
}

/// `\\?\Volume{...}\` for a drive root such as `C:\`.
fn volume_of(drive: &Path) -> Result<String, String> {
    let mut buf = [0u16; 64];
    // SAFETY: the buffer length is passed with the slice; 50 characters always fit.
    unsafe { GetVolumeNameForVolumeMountPointW(&HSTRING::from(drive.as_os_str()), &mut buf) }
        .map_err(text)?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

/// A WMI time, `20261222173000.123456+060` (local time and minutes from UTC), in Unix
/// ms.
fn parse_time(t: &str) -> Option<u64> {
    let digits = |from: usize, to: usize| t.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (digits(0, 4)?, digits(4, 6)?, digits(6, 8)?);
    let (hour, minute, second) = (digits(8, 10)?, digits(10, 12)?, digits(12, 14)?);
    let offset = digits(21, 25)?;
    // Days since 1970 in the Gregorian calendar, with years starting in March.
    let y = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = 365 * y + y / 4 - y / 100 + y / 400 + day_of_year - 719_468;
    let seconds = days * 86_400 + hour * 3600 + (minute - offset) * 60 + second;
    u64::try_from(seconds * 1000 + digits(15, 18)?).ok()
}

/// Ids go into WMI paths, so nothing but a GUID is accepted.
fn check_id(id: &str) -> Result<(), String> {
    let inner = id.strip_prefix('{').and_then(|i| i.strip_suffix('}'));
    match inner {
        Some(i) if i.len() == 36 && i.chars().all(|c| c.is_ascii_hexdigit() || c == '-') => Ok(()),
        _ => Err(format!("{id:?} is not a snapshot id")),
    }
}

impl Snapshots for WindowsSnapshots {
    fn list(&self) -> Result<Vec<Snapshot>, String> {
        let wmi = Wmi::connect()?;
        let drives: Vec<(PathBuf, String)> = ('A'..='Z')
            .map(|c| PathBuf::from(format!(r"{c}:\")))
            .filter_map(|d| Some((d.clone(), volume_of(&d).ok()?)))
            .collect();
        let mut all = Vec::new();
        for row in wmi.query("SELECT * FROM Win32_ShadowCopy")? {
            let volume = get_text(&row, w!("VolumeName"))?;
            let Some((drive, _)) = drives.iter().find(|(_, v)| v.eq_ignore_ascii_case(&volume))
            else {
                continue; // a drive without a letter
            };
            let time = get_text(&row, w!("InstallDate"))?;
            all.push(Snapshot {
                id: get_text(&row, w!("ID"))?,
                drive: drive.clone(),
                root: PathBuf::from(format!("{}\\", get_text(&row, w!("DeviceObject"))?)),
                taken_unix_ms: parse_time(&time)
                    .ok_or_else(|| format!("unexpected snapshot time {time:?}"))?,
            });
        }
        Ok(all)
    }

    fn create(&self, drive: &Path) -> Result<String, String> {
        let wmi = Wmi::connect()?;
        let class_name = BSTR::from("Win32_ShadowCopy");
        // SAFETY: the connection is live, and every out-pointer is a local that lives
        // across the call.
        unsafe {
            let mut class = None;
            wmi.services
                .GetObject(
                    &class_name,
                    WBEM_GENERIC_FLAG_TYPE(0),
                    None,
                    Some(&mut class),
                    None,
                )
                .map_err(text)?;
            let class = class.ok_or("Windows has no Win32_ShadowCopy")?;
            let (mut inputs, mut _outputs) = (None, None);
            class
                .GetMethod(w!("Create"), 0, &mut inputs, &mut _outputs)
                .map_err(text)?;
            let inputs = inputs
                .ok_or("Win32_ShadowCopy.Create takes no arguments")?
                .SpawnInstance(0)
                .map_err(text)?;
            for (name, value) in [
                (w!("Volume"), drive.to_string_lossy().into_owned()),
                (w!("Context"), "ClientAccessible".into()),
            ] {
                let value = VARIANT::from(BSTR::from(value));
                inputs.Put(name, 0, &value, 0).map_err(text)?;
            }
            let mut result = None;
            wmi.services
                .ExecMethod(
                    &class_name,
                    &BSTR::from("Create"),
                    WBEM_GENERIC_FLAG_TYPE(0),
                    None,
                    &inputs,
                    Some(&mut result),
                    None,
                )
                .map_err(text)?;
            let result = result.ok_or("no answer from the snapshot service")?;
            let code = get(&result, w!("ReturnValue"))?;
            match u32::try_from(&code).map_err(text)? {
                0 => get_text(&result, w!("ShadowID")),
                n => Err(reason(n).into()),
            }
        }
    }

    fn delete(&self, id: &str) -> Result<(), String> {
        check_id(id)?;
        let wmi = Wmi::connect()?;
        let path = BSTR::from(format!("Win32_ShadowCopy.ID=\"{id}\""));
        // SAFETY: the connection is live.
        unsafe {
            wmi.services
                .DeleteInstance(&path, WBEM_GENERIC_FLAG_TYPE(0), None, None)
        }
        .map_err(text)
    }

    fn free_percent(&self, drive: &Path) -> Result<u8, String> {
        let (mut total, mut free) = (0u64, 0u64);
        // SAFETY: out-pointers are locals that live across the call.
        unsafe {
            GetDiskFreeSpaceExW(
                &HSTRING::from(drive.as_os_str()),
                None,
                Some(&mut total),
                Some(&mut free),
            )
        }
        .map_err(text)?;
        Ok((u128::from(free) * 100 / u128::from(total.max(1))) as u8)
    }
}

/// Return values of `Win32_ShadowCopy.Create`.
fn reason(code: u32) -> &'static str {
    match code {
        1 => "access denied",
        2 => "Windows refused the arguments",
        3 => "the drive was not found",
        4 => "this kind of drive doesn't support snapshots",
        5 => "Windows doesn't support this kind of snapshot",
        6 => "there is no space for snapshots on it",
        7 => "the drive is busy",
        8 => "it already has as many snapshots as Windows allows",
        9 => "another snapshot is being taken",
        10 => "the snapshot service refused",
        11 => "the snapshot service is not registered",
        12 => "the snapshot service failed",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_converted_to_utc() {
        assert_eq!(
            parse_time("20261222173000.123456+000"),
            Some(1_797_960_600_123)
        );
        assert_eq!(
            parse_time("20261222213000.123456+240"),
            Some(1_797_960_600_123)
        );
        assert_eq!(
            parse_time("20240229000000.000000-300"),
            Some(1_709_182_800_000)
        );
        assert_eq!(parse_time("today"), None);
    }

    #[test]
    fn only_a_guid_is_an_id() {
        assert!(check_id("{3F2504E0-4F89-11D3-9A0C-0305E82C3301}").is_ok());
        assert!(check_id("{x\" OR \"1\"=\"1}").is_err());
        assert!(check_id("").is_err());
    }
}
