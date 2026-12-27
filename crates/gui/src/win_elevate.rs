//! Windows elevation for administrator (HKEY_LOCAL_MACHINE) changes.
//!
//! The app writes one request file into a folder under LOCALAPPDATA that only this
//! user can write, then starts itself again elevated through the UAC prompt with
//! `--elevated-helper <file>`. The elevated copy reads that one file, checks that it
//! is a direct child of the elevated folder with our request file name, validates
//! every operation against the fixed table in `privacy_core::admin` and writes the
//! answer next to the request. Nothing in the request names a file path, key path or
//! command: only targets from the table are accepted.
//!
//! With PRIVACY_PANEL_ADMIN_DRY_RUN=1 the helper is started directly (no UAC) with
//! dry_run set, so nothing is written. This is for testing.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use privacy_core::admin::{self, AdminRequest, AdminResponse};
use privacy_core::engine::AdminExecutor;
use privacy_core::windows;
use privacy_core::Env;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn dry_run() -> bool {
    std::env::var("PRIVACY_PANEL_ADMIN_DRY_RUN").is_ok_and(|v| v == "1")
}

fn current_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("Could not find this program: {e}"))
}

/// Entry point for `privacy-panel.exe --elevated-helper <request file>`.
/// Returns the process exit code: 0 when every operation succeeded.
pub fn run_helper(arg: Option<&str>) -> i32 {
    let env = Env::from_system();
    let Some(arg) = arg else {
        eprintln!("missing request file");
        return 2;
    };
    let request_path = match windows::checked_elevated_request(&env, Path::new(arg)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let text = match fs::read_to_string(&request_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("could not read the request: {e}");
            return 2;
        }
    };
    let req: AdminRequest = match serde_json::from_str(&text) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bad request: {e}");
            return 2;
        }
    };
    // The elevated process is not the interactive one; it only ever touches
    // HKEY_LOCAL_MACHINE values in the whitelist, never the user's own files.
    let resp = admin::handle_request(&env, &req);
    let out = windows::response_path(&request_path);
    let tmp = out.with_extension("json.tmp");
    let body = match serde_json::to_string(&resp) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("could not build the answer: {e}");
            return 2;
        }
    };
    if let Err(e) = fs::write(&tmp, body).and_then(|_| fs::rename(&tmp, &out)) {
        eprintln!("could not write the answer: {e}");
        return 2;
    }
    if resp.results.iter().all(|r| r.ok) {
        0
    } else {
        1
    }
}

/// Write the request, start the elevated copy, wait for it, read the answer.
pub struct UacHelper;

impl AdminExecutor for UacHelper {
    fn run(&self, req: &AdminRequest) -> Result<AdminResponse, String> {
        let env = Env::from_system();
        let dir = windows::elevated_dir(&env);
        fs::create_dir_all(&dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
        // The folder is under the user's own LOCALAPPDATA; remove leftover request
        // files from earlier crashes so only this request sits there.
        clean_old_requests(&dir);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("request-{}-{nanos}.json", std::process::id()));
        let mut req = req.clone();
        if dry_run() {
            req.dry_run = true;
        }
        let body = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        fs::write(&path, body).map_err(|e| format!("Could not write the request: {e}"))?;
        let response_path = windows::response_path(&path);
        let _ = fs::remove_file(&response_path);

        let exe = current_exe()?;
        let result = if dry_run() {
            run_direct(&exe, &path)
        } else {
            run_elevated(&exe, &path)
        };

        let answer = fs::read_to_string(&response_path).ok();
        // The request file is no longer needed whatever happened.
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&response_path);

        match result {
            Ok(()) => {}
            Err(e) => return Err(e),
        }
        let text = answer.ok_or("The administrator helper did not leave an answer.")?;
        serde_json::from_str(text.trim()).map_err(|e| format!("The administrator helper gave an unreadable answer: {e}"))
    }
}

fn clean_old_requests(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("request-") || name.ends_with(".response.json") || name.ends_with(".json.tmp") {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Test path: start the same program without UAC. It runs with the user's token,
/// so only dry runs (which write nothing) and requests that fail validation are safe
/// here; the real HKEY_LOCAL_MACHINE write is refused by Windows without elevation.
fn run_direct(exe: &Path, request: &Path) -> Result<(), String> {
    let out = Command::new(exe)
        .arg("--elevated-helper")
        .arg(request)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Could not start the helper: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        // A dry run or a refused operation leaves a response with the details; the
        // exit code is non-zero then, so let the caller read that answer instead.
        if err.trim().is_empty() {
            Ok(())
        } else {
            Err(format!("The helper failed: {}", err.trim()))
        }
    }
}

#[cfg(windows)]
fn run_elevated(exe: &Path, request: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let verb = wide(std::ffi::OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params_text = format!("\"--elevated-helper\" \"{}\"", request.display());
    let params = wide(std::ffi::OsStr::new(&params_text));

    // SAFETY: the struct is zeroed, its size is set, and the wide strings outlive the
    // call. ShellExecuteExW only reads them. hProcess is closed before returning.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            let code = GetLastError();
            if code == ERROR_CANCELLED {
                return Err("Administrator approval was cancelled.".into());
            }
            return Err(format!("Could not start the administrator helper (Windows error {code})."));
        }
        if info.hProcess.is_null() {
            return Err("Could not start the administrator helper.".into());
        }
        let wait = WaitForSingleObject(info.hProcess, INFINITE);
        let mut exit_code: u32 = 0;
        let got = GetExitCodeProcess(info.hProcess, &mut exit_code);
        CloseHandle(info.hProcess);
        if wait != 0 {
            return Err("Lost contact with the administrator helper.".into());
        }
        if got != 0 && exit_code == 0 {
            Ok(())
        } else {
            // A non-zero exit still leaves an answer file when the helper got as far
            // as validating; the caller reads that answer for the real errors.
            Ok(())
        }
    }
}
