//! Windows registry access. The target table decides exactly which key, value and type
//! may be touched; this module only reads and writes that one value.

use crate::target::RegistryTarget;

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::target::{RegHive, RegKind};
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    fn hive_key(hive: RegHive) -> winreg::HKEY {
        match hive {
            RegHive::CurrentUser => HKEY_CURRENT_USER,
            RegHive::LocalMachine => HKEY_LOCAL_MACHINE,
        }
    }

    pub fn read(t: &RegistryTarget) -> Result<Option<String>, String> {
        let root = RegKey::predef(hive_key(t.hive));
        let key = match root.open_subkey(&t.path) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("HKEY_{}\\{}: {e}", t.hive.short(), t.path)),
        };
        match t.kind {
            RegKind::Dword => match key.get_value::<u32, _>(&t.value) {
                Ok(v) => Ok(Some(v.to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("{}\\{}: {e}", t.path, t.value)),
            },
            RegKind::Sz => match key.get_value::<String, _>(&t.value) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("{}\\{}: {e}", t.path, t.value)),
            },
        }
    }

    pub fn write(t: &RegistryTarget, raw: Option<&str>) -> Result<(), String> {
        let root = RegKey::predef(hive_key(t.hive));
        match raw {
            None => {
                let key = match root.open_subkey_with_flags(&t.path, winreg::enums::KEY_SET_VALUE) {
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(format!("HKEY_{}\\{}: {e}", t.hive.short(), t.path)),
                };
                match key.delete_value(&t.value) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(format!("{}\\{}: {e}", t.path, t.value)),
                }
            }
            Some(raw) => {
                let (key, _) = root
                    .create_subkey(&t.path)
                    .map_err(|e| format!("HKEY_{}\\{}: {e}", t.hive.short(), t.path))?;
                match t.kind {
                    RegKind::Dword => {
                        let v: u32 = raw
                            .trim()
                            .parse()
                            .map_err(|_| format!("{:?} is not a number for {}", raw, t.describe()))?;
                        key.set_value(&t.value, &v).map_err(|e| format!("{}\\{}: {e}", t.path, t.value))
                    }
                    RegKind::Sz => key
                        .set_value(&t.value, &raw.to_string())
                        .map_err(|e| format!("{}\\{}: {e}", t.path, t.value)),
                }
            }
        }
    }

    pub fn list_subkeys(path: &str) -> Result<Vec<String>, String> {
        let root = RegKey::predef(HKEY_CURRENT_USER);
        let key = match root.open_subkey(path) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(format!("HKCU\\{path}: {e}")),
        };
        Ok(key.enum_keys().filter_map(|k| k.ok()).collect())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn read(_t: &RegistryTarget) -> Result<Option<String>, String> {
        Err("The Windows registry is not available on this system.".into())
    }

    pub fn write(_t: &RegistryTarget, _raw: Option<&str>) -> Result<(), String> {
        Err("The Windows registry is not available on this system.".into())
    }

    pub fn list_subkeys(_path: &str) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
}

pub use imp::{list_subkeys, read, write};
