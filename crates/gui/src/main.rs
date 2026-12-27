//! Privacy Panel: shows and changes the privacy settings of the apps and the system
//! on this computer.
//!
//! Linux: GTK4/libadwaita window over the Linux providers.
//! Windows: native egui window over the Windows registry catalogue, with UAC for
//! all-user (HKEY_LOCAL_MACHINE) values.
//!
//! Test options (not needed for normal use):
//!   --dump-json                 print everything found as JSON and exit (no window)
//!   --selftest-screenshot DIR   Linux only: render every page to PNG files and exit
//!   --elevated-helper FILE      Windows only: internal, run one request elevated

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(not(windows))]
mod dialogs;
#[cfg(not(windows))]
mod icons;
#[cfg(not(windows))]
mod pkexec;
#[cfg(not(windows))]
mod rows;
#[cfg(not(windows))]
mod selftest;
#[cfg(not(windows))]
mod ui;

#[cfg(windows)]
mod win_elevate;
#[cfg(windows)]
mod win_ui;

#[cfg(not(windows))]
const APP_ID: &str = "guru.freberg.PrivacyPanel";

#[cfg(not(windows))]
fn main() -> gtk::glib::ExitCode {
    use adw::prelude::*;
    // In the AppImage, GTK uses the host's GPU drivers, and older ones (Mesa 20 on
    // Ubuntu 20.04, for example) crash GTK's GL renderer. This app needs no GPU, so
    // draw in software there unless the user chose a renderer.
    if std::env::var_os("APPIMAGE").is_some() && std::env::var_os("GSK_RENDERER").is_none() {
        std::env::set_var("GSK_RENDERER", "cairo");
    }
    // Built-in icons (see icons/README.md). GtkApplication adds
    // /guru/freberg/PrivacyPanel/icons to the icon theme because of the app id.
    gtk::gio::resources_register_include!("icons.gresource").expect("built-in icons");
    let args: Vec<String> = std::env::args().collect();
    let env = privacy_core::Env::from_system();

    if args.iter().any(|a| a == "--dump-json") {
        let m = privacy_core::providers::collect_all(&env);
        println!("{}", serde_json::to_string_pretty(&m).unwrap());
        return gtk::glib::ExitCode::SUCCESS;
    }
    let shots = args
        .iter()
        .position(|a| a == "--selftest-screenshot")
        .and_then(|i| args.get(i + 1))
        .map(std::path::PathBuf::from);

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(if shots.is_some() { gtk::gio::ApplicationFlags::NON_UNIQUE } else { Default::default() })
        .build();
    app.connect_activate(move |app| {
        if let Some(w) = app.active_window() {
            w.present();
            return;
        }
        gtk::Window::set_default_icon_name(APP_ID);
        let ui = ui::Ui::new(app, env.clone());
        ui.window.present();
        ui.reload();
        if let Some(dir) = shots.clone() {
            selftest::run(ui, dir);
        }
    });
    // GTK must not see our own options.
    app.run_with_args(&args[..1])
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let env = privacy_core::Env::from_system();

    // Internal mode: this is the elevated copy started by the UAC prompt. It must be
    // handled before anything opens a window.
    if let Some(i) = args.iter().position(|a| a == "--elevated-helper") {
        let code = win_elevate::run_helper(args.get(i + 1).map(String::as_str));
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--dump-json") {
        let m = privacy_core::providers::collect_all(&env);
        println!("{}", serde_json::to_string_pretty(&m).unwrap());
        return;
    }

    win_ui::run(env);
}
