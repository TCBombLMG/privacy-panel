//! The Windows catalogue, checked on every platform against a fake Windows profile
//! tree: browsers and mail clients per profile, the built-in TOML apps, other apps
//! found through Start menu shortcuts, browser policies for all users, Windows
//! Settings, services, crash dumps, and the registry gating that keeps tests away
//! from the real registry. Also checks that every row has a plain-words explanation
//! and that no text has a long dash.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use privacy_core::about::POLICY_NOTE;
use privacy_core::admin::{validate, AdminOp, AdminTarget};
use privacy_core::describe;
use privacy_core::providers::collect_windows;
use privacy_core::target::{RegHive, RegKind, RegistryTarget, Target};
use privacy_core::windows::{admin_defs as windows_admin_defs, LOGS_APP};
use privacy_core::{AppSource, Env, Kind, Model, Section, Setting, Value};

fn put(p: &Path, text: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

fn processes(names: &[&str]) -> Option<HashSet<String>> {
    Some(names.iter().map(|s| s.to_string()).collect())
}

/// A fake Windows account: roaming settings in APPDATA, local data in LOCALAPPDATA,
/// and a fake C: drive under `<base>/root`. Not live, so the real registry is never
/// read or written.
fn win_env(base: &Path) -> Env {
    let home = base.join("home");
    let local = home.join("AppData/Local");
    let roaming = home.join("AppData/Roaming");
    Env {
        home,
        config: roaming,
        data: local.clone(),
        cache: local.clone(),
        state: local,
        root: base.join("root"),
        live: false,
        processes: processes(&["brave.exe", "soffice.bin"]),
        desktop: "windows".into(),
    }
}

fn mozilla_profile(env: &Env, dir: &str, pid: &str, name: &str) {
    let base = env.expand(dir);
    put(
        &base.join("profiles.ini"),
        &format!("[Profile0]\nName={name}\nIsRelative=1\nPath={pid}\nDefault=1\n"),
    );
    put(&base.join(pid).join("prefs.js"), "// Mozilla User Preferences\n");
}

fn chromium_profile(env: &Env, dir: &str, pid: &str) {
    let base = env.expand(dir);
    put(&base.join("Local State"), "{}\n");
    put(&base.join(pid).join("Preferences"), "{}\n");
}

fn build() -> (Env, Model) {
    let b = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/test-windows-catalogue");
    let _ = fs::remove_dir_all(&b);
    let env = win_env(&b);

    // Mozilla browsers and Thunderbird store profiles under Roaming.
    mozilla_profile(&env, "$APPDATA/Mozilla/Firefox", "fx.default", "default");
    mozilla_profile(&env, "$APPDATA/LibreWolf", "lw.default", "default");
    mozilla_profile(&env, "$APPDATA/Thunderbird", "tb.default", "default");
    // Waterfox is installed but has never been started, so it has no profile yet.
    put(&env.expand("/Program Files/Waterfox/waterfox.exe"), "");

    // Brave: two profiles, with the second one renamed in Local State.
    put(&env.expand("/Program Files/BraveSoftware/Brave-Browser/Application/brave.exe"), "");
    chromium_profile(&env, "$LOCALAPPDATA/BraveSoftware/Brave-Browser", "Default");
    chromium_profile(&env, "$LOCALAPPDATA/BraveSoftware/Brave-Browser", "Profile 1");
    put(
        &env.expand("$LOCALAPPDATA/BraveSoftware/Brave-Browser/Local State"),
        "{\"profile\":{\"info_cache\":{\"Profile 1\":{\"name\":\"Work\"}}}}\n",
    );

    // Opera keeps its single profile directly in the base folder (no Default folder).
    put(&env.expand("$LOCALAPPDATA/Programs/Opera/opera.exe"), "");
    put(&env.expand("$APPDATA/Opera Software/Opera Stable/Preferences"), "{}\n");

    // Built-in TOML apps as they are installed on Windows.
    put(&env.expand("$APPDATA/vlc/vlcrc"), "# test\n");
    put(&env.expand("/Program Files/LibreOffice/program/soffice.exe"), "");
    put(&env.expand("$APPDATA/LibreOffice/4/user/registrymodifications.xcu"), "<?xml version=\"1.0\"?>\n<oor:items/>\n");
    put(&env.expand("/Program Files/FileZilla FTP Client/filezilla.exe"), "");
    put(&env.expand("$APPDATA/FileZilla/filezilla.xml"), "<FileZilla3/>\n");
    put(&env.expand("$LOCALAPPDATA/Programs/Microsoft VS Code/Code.exe"), "");
    put(&env.expand("$APPDATA/Code/User/settings.json"), "{}\n");

    // Start menu shortcuts: an unknown app in both the all-users and the user folder
    // (listed once), one in a nested folder, a shortcut for an app already listed,
    // and shortcuts that are not apps.
    let all = env.sys("/ProgramData/Microsoft/Windows/Start Menu/Programs");
    let user = env.config.join("Microsoft/Windows/Start Menu/Programs");
    put(&all.join("Unknown Tool.lnk"), "");
    put(&user.join("unknown tool.lnk"), "");
    put(&all.join("Vendor/Other App.lnk"), "");
    put(&user.join("My Notes.lnk"), "");
    put(&all.join("LibreWolf Private Browsing.lnk"), "");
    put(&user.join("Uninstall Something.lnk"), "");
    put(&all.join("Unknown Tool Website.lnk"), "");

    let model = collect_windows(&env);
    (env, model)
}

fn catalogue() -> &'static (Env, Model) {
    static C: OnceLock<(Env, Model)> = OnceLock::new();
    C.get_or_init(build)
}

fn setting<'a>(model: &'a Model, id: &str) -> &'a Setting {
    model.setting(id).unwrap_or_else(|| {
        let ids: Vec<&str> = model.settings.iter().map(|s| s.id.as_str()).collect();
        panic!("missing setting {id}; the model has {ids:?}")
    })
}

fn has_long_dash(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}'))
}

const CHROMIUM_POLICIES: &[&str] = &[
    "MetricsReportingEnabled",
    "UrlKeyedAnonymizedDataCollectionEnabled",
    "SafeBrowsingExtendedReportingEnabled",
    "AlternateErrorPagesEnabled",
    "SpellCheckServiceEnabled",
    "SearchSuggestEnabled",
    "NetworkPredictionOptions",
    "WebRtcIPHandling",
    "BlockThirdPartyCookies",
    "BackgroundModeEnabled",
    "PrivacySandboxAdTopicsEnabled",
    "PrivacySandboxSiteEnabledAdsEnabled",
    "PrivacySandboxAdMeasurementEnabled",
];

const FIREFOX_POLICIES: &[&str] = &[
    "policies.DisableTelemetry",
    "policies.DisableFirefoxStudies",
    "policies.DisablePocket",
    "policies.NetworkPrediction",
    "policies.CaptivePortal",
    "FirefoxSuggest.SponsoredSuggestions",
    "FirefoxSuggest.ImproveSuggest",
    "EnableTrackingProtection.Value",
];

const BRAVE_EXTRA_POLICIES: &[&str] = &[
    "BraveP3AEnabled",
    "BraveStatsPingEnabled",
    "BraveWebDiscoveryEnabled",
    "BraveRewardsDisabled",
    "BraveWalletDisabled",
    "BraveVPNDisabled",
    "BraveAIChatEnabled",
    "BraveNewsDisabled",
];

#[test]
fn mozilla_browsers_and_thunderbird_are_found_in_windows_profile_folders() {
    let (_, model) = catalogue();
    let keys = [
        "datareporting.healthreport.uploadEnabled",
        "app.shield.optoutstudies.enabled",
        "browser.discovery.enabled",
        "browser.newtabpage.activity-stream.showSponsored",
        "browser.urlbar.suggest.quicksuggest.sponsored",
        "privacy.trackingprotection.enabled",
        "privacy.globalprivacycontrol.enabled",
        "dom.security.https_only_mode",
        "media.peerconnection.ice.default_address_only",
        "geo.enabled",
        "trr",
    ];
    for (app, pid, proc) in [("firefox", "fx.default", "firefox.exe"), ("librewolf", "lw.default", "librewolf.exe")] {
        let a = model.app(app).unwrap_or_else(|| panic!("{app} app is missing"));
        assert_eq!(a.processes, vec![proc.to_string()], "{app}");
        for key in keys {
            let id = format!("{app}@{pid}.{key}");
            let s = setting(model, &id);
            assert_eq!(s.app_id, app, "{id}");
            assert_eq!(s.section, Section::Browsers, "{id}");
            assert_eq!(s.group.as_deref(), Some("Profile: default"), "{id}");
            assert!(matches!(s.kind, Kind::Bool | Kind::Choice(_)), "{id} is not editable");
            assert!(s.requires_closed.iter().any(|p| p == proc), "{id}: does not ask to close {proc} first");
            assert!(matches!(s.spec.target, Target::MozPref { .. }), "{id}");
        }
        let trr = setting(model, &format!("{app}@{pid}.trr"));
        assert!(matches!(trr.kind, Kind::Choice(_)), "{app}: DNS over HTTPS is not a choice");
        assert!(trr.spec.map.entries.len() >= 4, "{app}: DNS over HTTPS has too few choices");
    }

    // Thunderbird has its mail settings in the Applications section and no DNS over
    // HTTPS row.
    let tb = model.app("thunderbird").expect("thunderbird app is missing");
    assert_eq!(tb.processes, vec!["thunderbird.exe".to_string()]);
    for key in [
        "datareporting.healthreport.uploadEnabled",
        "mailnews.message_display.disable_remote_image",
        "mailnews.start_page.enabled",
        "mailnews.headers.sendUserAgent",
        "privacy.donottrackheader.enabled",
    ] {
        let s = setting(model, &format!("thunderbird@tb.default.{key}"));
        assert_eq!(s.section, Section::Applications, "{}", s.id);
        assert!(s.requires_closed.iter().any(|p| p == "thunderbird.exe"), "{}", s.id);
    }
    assert!(!model.settings_for_app("thunderbird").any(|s| s.id.ends_with(".trr")));

    // Installed but never started: listed, says there is no profile yet, and offers
    // no profile settings.
    let wf = model.app("waterfox").expect("waterfox app is missing");
    assert_eq!(wf.processes, vec!["waterfox.exe".to_string()]);
    let rows: Vec<&Setting> = model.settings_for_app("waterfox").collect();
    assert_eq!(rows.len(), 1, "waterfox rows: {:?}", rows.iter().map(|s| &s.id).collect::<Vec<_>>());
    assert_eq!(rows[0].id, "waterfox.noprofile");
    assert!(matches!(rows[0].kind, Kind::Info), "noprofile row should be read-only");
    assert!(rows[0].about.is_some(), "noprofile row has no about text");

    // Not installed and no profile: nothing is listed for them.
    for app in ["floorp", "zen"] {
        assert!(model.app(app).is_none(), "{app} should not be listed");
        assert_eq!(model.settings_for_app(app).count(), 0, "{app}");
    }
}

#[test]
fn chromium_browsers_are_found_in_windows_profile_folders() {
    let (_, model) = catalogue();

    // Brave with two profiles and its own settings.
    let brave = model.app("brave").expect("brave app is missing");
    assert_eq!(brave.processes, vec!["brave.exe".to_string()]);
    for id in [
        "brave.metrics",
        "brave.background",
        "brave.p3a",
        "brave.stats",
        "brave@Default.suggest",
        "brave@Default.errorpages",
        "brave@Default.spelling",
        "brave@Default.prediction",
        "brave@Default.webrtc",
        "brave@Default.cookies",
        "brave@Default.webdiscovery",
        "brave@Default.sponsored",
        "brave@Profile 1.suggest",
        "brave@Profile 1.cookies",
        "brave@Profile 1.webdiscovery",
        "brave@Profile 1.sponsored",
    ] {
        let s = setting(model, id);
        assert_eq!(s.app_id, "brave", "{id}");
        assert_eq!(s.section, Section::Browsers, "{id}");
        assert!(matches!(s.spec.target, Target::Json { .. }), "{id}");
        assert!(s.requires_closed.iter().any(|p| p == "brave.exe"), "{id}: does not ask to close Brave first");
        assert!(matches!(s.kind, Kind::Bool | Kind::Choice(_)), "{id} is not editable");
    }
    assert_eq!(setting(model, "brave.metrics").group.as_deref(), Some("Whole browser"));
    assert_eq!(setting(model, "brave@Default.suggest").group.as_deref(), Some("Profile: Default"));
    // The renamed profile shows its name from Local State.
    assert_eq!(setting(model, "brave@Profile 1.suggest").group.as_deref(), Some("Profile: Work"));
    assert!(matches!(setting(model, "brave@Default.cookies").kind, Kind::Choice(_)));

    // Opera stores its single profile directly in the base folder.
    let opera = model.app("opera").expect("opera app is missing");
    assert_eq!(opera.processes, vec!["opera.exe".to_string()]);
    for id in [
        "opera.metrics", "opera.background",
        "opera@Default.suggest", "opera@Default.errorpages", "opera@Default.spelling",
        "opera@Default.prediction", "opera@Default.webrtc", "opera@Default.cookies",
    ] {
        let s = setting(model, id);
        assert_eq!(s.app_id, "opera", "{id}");
        assert_eq!(s.section, Section::Browsers, "{id}");
        assert!(s.requires_closed.iter().any(|p| p == "opera.exe"), "{id}");
    }
    assert_eq!(setting(model, "opera@Default.suggest").group.as_deref(), Some("Profile: Default"));
    assert!(matches!(setting(model, "opera@Default.suggest").spec.target, Target::Json { .. }));
    // Brave's own settings are not offered for Opera.
    for id in ["opera.p3a", "opera.stats", "opera@Default.webdiscovery", "opera@Default.sponsored"] {
        assert!(model.setting(id).is_none(), "{id} should not exist for Opera");
    }

    // Browsers that are not installed have no app and no settings.
    for app in ["google-chrome", "chromium", "vivaldi", "microsoft-edge"] {
        assert!(model.app(app).is_none(), "{app} should not be listed");
        assert_eq!(model.settings_for_app(app).count(), 0, "{app}");
    }
}

#[test]
fn builtin_toml_apps_are_found_at_windows_paths() {
    let (env, model) = catalogue();
    let expected: &[(&str, &[&str])] = &[
        ("vlc", &["vlc.metadata-network-access", "vlc.recentplay"]),
        (
            "libreoffice",
            &[
                "libreoffice.updatecheck",
                "libreoffice.removepersonalinfo",
                "libreoffice.crashreport",
                "libreoffice.usage",
                "libreoffice.macros",
                "libreoffice.picklist",
            ],
        ),
        ("filezilla", &["filezilla.kiosk"]),
        ("vscode", &["vscode.telemetry", "vscode.experiments", "vscode.nlsearch", "vscode.npm"]),
    ];
    for (app, ids) in expected {
        assert!(model.app(app).is_some(), "{app} app is missing");
        for id in *ids {
            let s = setting(model, id);
            assert_eq!(s.app_id, *app, "{id}");
            let editable = matches!(s.kind, Kind::Bool | Kind::Choice(_));
            assert!(editable, "{id} is not editable");
            assert_eq!(s.section, Section::Applications, "{id}");
        }
    }

    // Each app's settings point at the Windows file, not the Linux one.
    let vlc = setting(model, "vlc.metadata-network-access");
    match &vlc.spec.target {
        Target::Ini { path, .. } => assert_eq!(path, &env.expand("$APPDATA/vlc/vlcrc")),
        other => panic!("VLC target is {other:?}"),
    }
    let lo = setting(model, "libreoffice.updatecheck");
    match &lo.spec.target {
        Target::Xcu { path, .. } => assert_eq!(path, &env.expand("$APPDATA/LibreOffice/4/user/registrymodifications.xcu")),
        other => panic!("LibreOffice target is {other:?}"),
    }
    let fz = setting(model, "filezilla.kiosk");
    match &fz.spec.target {
        Target::XmlSetting { path, .. } => assert_eq!(path, &env.expand("$APPDATA/FileZilla/filezilla.xml")),
        other => panic!("FileZilla target is {other:?}"),
    }
    let code = setting(model, "vscode.telemetry");
    match &code.spec.target {
        Target::Json { path, .. } => assert_eq!(path, &env.expand("$APPDATA/Code/User/settings.json")),
        other => panic!("VS Code target is {other:?}"),
    }
    assert!(matches!(fz.kind, Kind::Choice(_)), "filezilla.kiosk should be a choice");

    // Process names are the Windows ones, so "Close ... first" names the right program.
    assert_eq!(model.app("vlc").unwrap().processes, vec!["vlc.exe".to_string()]);
    assert_eq!(model.app("libreoffice").unwrap().processes, vec!["soffice.bin".to_string(), "soffice.exe".to_string()]);
    assert_eq!(model.app("filezilla").unwrap().processes, vec!["filezilla.exe".to_string()]);
    assert_eq!(model.app("vscode").unwrap().processes, vec!["code.exe".to_string()]);
    assert!(vlc.requires_closed.iter().any(|p| p == "vlc.exe"), "VLC should ask to close vlc.exe first");
    assert!(lo.requires_closed.iter().any(|p| p == "soffice.bin"), "LibreOffice should ask to close soffice.bin first");

    // Apps that are not installed under their Windows paths are not offered.
    for app in ["gimp", "audacity", "transmission", "heroic", "vscodium"] {
        assert!(model.app(app).is_none(), "{app} should not be listed");
        assert_eq!(model.settings_for_app(app).count(), 0, "{app}");
    }
}

#[test]
fn start_menu_apps_without_settings_are_listed_honestly() {
    let (_, model) = catalogue();
    let mut names: Vec<&str> = model
        .apps
        .iter()
        .filter(|a| a.id.starts_with("win.app."))
        .map(|a| a.name.as_str())
        .collect();
    names.sort();
    assert_eq!(names, vec!["My Notes", "Other App", "Unknown Tool"], "start menu apps");

    for a in model.apps.iter().filter(|a| a.id.starts_with("win.app.")) {
        assert_eq!(a.source, AppSource::Native, "{}", a.id);
        assert_eq!(model.settings_for_app(&a.id).count(), 0, "{} must have no settings", a.id);
        let about = a.about.as_deref().unwrap_or("");
        assert!(about.contains("knows no privacy settings"), "{}: about should say nothing is known: {about}", a.id);
        assert!(!has_long_dash(about), "{}: long dash in about", a.id);
    }
    for a in &model.apps {
        let lower = a.name.to_lowercase();
        assert!(!lower.contains("uninstall"), "{} should be skipped", a.name);
        assert!(!lower.contains("website"), "{} should be skipped", a.name);
        assert!(!lower.starts_with("librewolf private"), "{} duplicates LibreWolf", a.name);
    }
}

#[test]
fn browser_policies_are_offered_only_for_installed_browsers() {
    let (_, model) = catalogue();

    let mut expected: Vec<(String, &str)> = Vec::new();
    for name in FIREFOX_POLICIES {
        expected.push((format!("win.bpolicy.firefox.{name}"), "firefox"));
    }
    for name in CHROMIUM_POLICIES {
        expected.push((format!("win.bpolicy.brave.{name}"), "brave"));
    }
    for name in BRAVE_EXTRA_POLICIES {
        expected.push((format!("win.bpolicy.brave.{name}"), "brave"));
    }

    let actual: Vec<String> = model
        .settings
        .iter()
        .filter(|s| s.id.starts_with("win.bpolicy."))
        .map(|s| s.id.clone())
        .collect();
    let mut actual_sorted = actual.clone();
    actual_sorted.sort();
    let mut expected_ids: Vec<String> = expected.iter().map(|(id, _)| id.clone()).collect();
    expected_ids.sort();
    assert_eq!(actual_sorted, expected_ids, "browser policy rows");

    for (id, app) in &expected {
        let s = setting(model, id);
        assert_eq!(s.app_id, *app, "{id}");
        assert_eq!(s.section, Section::Browsers, "{id}");
        assert_eq!(s.group.as_deref(), Some("Policies for all users"), "{id}");
        assert!(matches!(s.kind, Kind::Bool), "{id}");
        let Target::Admin(AdminTarget::Registry(r)) = &s.spec.target else {
            panic!("{id}: policy is not a local-machine registry value");
        };
        assert_eq!(r.hive, RegHive::LocalMachine, "{id}");
        let expected_kind = if id.ends_with(".WebRtcIPHandling") { RegKind::Sz } else { RegKind::Dword };
        assert_eq!(r.kind, expected_kind, "{id}");
        // On writes the enforcing value; Off removes the value.
        assert_eq!(s.spec.map.raw_for(&Value::Bool(false)), Some(None), "{id}: Off must remove the value");
        assert_eq!(s.spec.map.raw_for(&Value::Bool(true)).map(|v| v.is_some()), Some(true), "{id}: On must write a value");
        assert!(s.recommended.is_none(), "{id}: policy rows have no recommendation");
        let about = s.about.as_deref().unwrap_or("");
        assert!(about.contains(POLICY_NOTE), "{id}: policy note missing");
    }

    // Spot-check the values that enforce the privacy rule.
    for (id, raw) in [
        ("win.bpolicy.firefox.policies.DisableTelemetry", "1"),
        ("win.bpolicy.firefox.policies.NetworkPrediction", "0"),
        ("win.bpolicy.firefox.FirefoxSuggest.SponsoredSuggestions", "0"),
        ("win.bpolicy.firefox.EnableTrackingProtection.Value", "1"),
        ("win.bpolicy.brave.MetricsReportingEnabled", "0"),
        ("win.bpolicy.brave.NetworkPredictionOptions", "2"),
        ("win.bpolicy.brave.WebRtcIPHandling", "default_public_interface_only"),
        ("win.bpolicy.brave.BlockThirdPartyCookies", "1"),
        ("win.bpolicy.brave.BraveP3AEnabled", "0"),
        ("win.bpolicy.brave.BraveRewardsDisabled", "1"),
        ("win.bpolicy.brave.BraveAIChatEnabled", "0"),
    ] {
        let s = setting(model, id);
        assert_eq!(s.spec.map.raw_for(&Value::Bool(true)), Some(Some(raw.to_string())), "{id} On raw");
    }

    // Uninstalled browsers get no policy rows, and Opera and Vivaldi have none at all.
    for app in ["google-chrome", "chromium", "microsoft-edge", "vivaldi", "opera"] {
        let prefix = format!("win.bpolicy.{app}.");
        assert!(
            !model.settings.iter().any(|s| s.id.starts_with(&prefix)),
            "{app} has policy rows although it is not installed or has no policies"
        );
    }
}

#[test]
fn windows_services_crash_dumps_and_connectivity_checks_are_present() {
    let (_, model) = catalogue();

    for id in [
        "win.service.bluetooth",
        "win.service.sshd",
        "win.service.mobile-broadband",
        "win.service.location",
        "win.service.network-publication",
        "win.service.ssdp",
        "win.gpo.connectivity-check",
        "win.logs.crash-dump",
    ] {
        let s = setting(model, id);
        assert!(model.app(&s.app_id).is_some(), "{id}: app {} is missing", s.app_id);
        assert!(matches!(s.kind, Kind::Bool | Kind::Choice(_)), "{id} is not editable");
        assert!(matches!(s.spec.target, Target::Admin(AdminTarget::Registry(_))), "{id} is not an administrator setting");
        assert!(!s.title.is_empty() && !s.explanation.is_empty(), "{id}");
    }

    let app_of = |id: &str| setting(model, id).app_id.clone();
    assert_eq!(app_of("win.service.bluetooth"), "windows-services");
    assert_eq!(app_of("win.gpo.connectivity-check"), "windows-policy");
    assert_eq!(app_of("win.logs.crash-dump"), LOGS_APP);
    assert!(model.app(LOGS_APP).is_some(), "windows-logs app is missing");
    assert!(model.app("windows-services").is_some());
    assert!(model.app("windows-policy").is_some());
    assert!(model.app("windows-permissions").is_some());
    assert!(model.app("windows-settings").is_some());

    // Services are a Start value: On means manual/automatic start, Off disabled.
    for (id, svc) in [
        ("win.service.bluetooth", "bthserv"),
        ("win.service.sshd", "sshd"),
        ("win.service.mobile-broadband", "WwanSvc"),
        ("win.service.location", "lfsvc"),
        ("win.service.network-publication", "FDResPub"),
        ("win.service.ssdp", "SSDPSRV"),
    ] {
        let s = setting(model, id);
        let Target::Admin(AdminTarget::Registry(r)) = &s.spec.target else { panic!("{id}: not a registry target") };
        assert_eq!(r.value, "Start", "{id}");
        assert!(r.path.ends_with(svc), "{id}: path {} should end with {svc}", r.path);
        assert_eq!(s.spec.map.raw_for(&Value::Bool(true)), Some(Some("3".to_string())), "{id} On raw");
        assert_eq!(s.spec.map.raw_for(&Value::Bool(false)), Some(Some("4".to_string())), "{id} Off raw");
        assert_eq!(s.group.as_deref(), Some("Services"), "{id}");
    }

    // The connectivity check writes NoActiveProbe = 1 to turn checks off.
    let ncsi = setting(model, "win.gpo.connectivity-check");
    let Target::Admin(AdminTarget::Registry(r)) = &ncsi.spec.target else { panic!("ncsi is not a registry target") };
    assert_eq!(r.value, "NoActiveProbe");
    assert!(r.path.ends_with("NetworkConnectivityStatusIndicator"), "{}", r.path);
    assert_eq!(ncsi.spec.map.raw_for(&Value::Bool(true)), Some(Some("0".to_string())), "On raw");
    assert_eq!(ncsi.spec.map.raw_for(&Value::Bool(false)), Some(Some("1".to_string())), "Off raw");
    assert_eq!(ncsi.recommended, Some(Value::Bool(false)), "connectivity checks should recommend Off");

    // Crash dump is a choice, recommending no dump.
    let dump = setting(model, "win.logs.crash-dump");
    let Target::Admin(AdminTarget::Registry(r)) = &dump.spec.target else { panic!("crash dump is not a registry target") };
    assert_eq!(r.value, "CrashDumpEnabled");
    assert!(r.path.ends_with("CrashControl"), "{}", r.path);
    let Kind::Choice(opts) = &dump.kind else { panic!("crash dump should be a choice") };
    assert_eq!(opts.len(), 5, "crash dump options");
    assert_eq!(dump.recommended, Some(Value::Choice("0".to_string())), "crash dump should recommend None");
    assert_eq!(dump.spec.default, Some(Value::Choice("7".to_string())), "Windows default is Automatic");
    assert_eq!(dump.spec.map.raw_for(&Value::Choice("0".to_string())), Some(Some("0".to_string())));
    assert_eq!(dump.spec.map.raw_for(&Value::Choice("3".to_string())), Some(Some("3".to_string())));
    assert_eq!(dump.spec.map.raw_for(&Value::Choice("7".to_string())), Some(Some("7".to_string())));
    assert_eq!(dump.section, Section::System);
}

#[test]
fn helper_whitelist_accepts_policy_values_and_removals() {
    let defs = windows_admin_defs();
    let find = |id: &str| {
        defs.iter()
            .find(|d| d.id == id)
            .unwrap_or_else(|| panic!("windows admin_defs() has no {id}"))
    };
    let ok = |id: &str, raw: Option<&str>| {
        let d = find(id);
        let op = AdminOp { target: d.target.clone(), raw: raw.map(String::from) };
        validate(&op, &defs).map(|_| ()).map_err(|e| e.to_string())
    };

    // A policy accepts its enforcing value and a removal, and nothing else.
    let d = find("win.bpolicy.brave.BlockThirdPartyCookies");
    assert_eq!(d.target, AdminTarget::Registry(RegistryTarget {
        hive: RegHive::LocalMachine,
        path: r"SOFTWARE\Policies\BraveSoftware\Brave".into(),
        value: "BlockThirdPartyCookies".into(),
        kind: RegKind::Dword,
    }));
    assert!(ok("win.bpolicy.brave.BlockThirdPartyCookies", Some("1")).is_ok());
    assert!(ok("win.bpolicy.brave.BlockThirdPartyCookies", None).is_ok(), "Off removes the value");
    assert!(ok("win.bpolicy.brave.BlockThirdPartyCookies", Some("0")).is_err());
    assert!(ok("win.bpolicy.brave.BlockThirdPartyCookies", Some("2")).is_err());
    // String-valued policies accept only their fixed value.
    assert!(ok("win.bpolicy.brave.WebRtcIPHandling", Some("default_public_interface_only")).is_ok());
    assert!(ok("win.bpolicy.brave.WebRtcIPHandling", Some("disable_non_proxied_udp")).is_err());
    assert!(ok("win.bpolicy.firefox.policies.DisableTelemetry", Some("1")).is_ok());

    // Services accept Start 3 or 4 only.
    assert!(ok("win.service.bluetooth", Some("3")).is_ok());
    assert!(ok("win.service.bluetooth", Some("4")).is_ok());
    assert!(ok("win.service.bluetooth", Some("2")).is_err());
    assert!(ok("win.service.sshd", Some("3")).is_ok());

    // Crash dump accepts its five documented values only.
    for raw in ["0", "1", "2", "3", "7"] {
        assert!(ok("win.logs.crash-dump", Some(raw)).is_ok(), "crash dump value {raw}");
    }
    assert!(ok("win.logs.crash-dump", Some("4")).is_err());
    assert!(ok("win.logs.crash-dump", Some("")) .is_err());

    // WER queue companion values are whitelisted as hidden definitions.
    assert!(ok("win.gpo.wer-queue", Some("1")).is_ok());
    let extra = find("win.gpo.wer-queue.extra.DisableQueue");
    let AdminTarget::Registry(r) = &extra.target else { panic!("companion is not a registry value") };
    assert_eq!(r.value, "DisableQueue");
    assert!(ok("win.gpo.wer-queue.extra.DisableQueue", Some("0")).is_ok());

    // A made-up target is refused even if everything else looks valid.
    let bogus = AdminOp {
        target: AdminTarget::Registry(RegistryTarget {
            hive: RegHive::LocalMachine,
            path: r"SOFTWARE\Policies\BraveSoftware\Brave".into(),
            value: "NotARealPolicy".into(),
            kind: RegKind::Dword,
        }),
        raw: Some("1".into()),
    };
    assert!(validate(&bogus, &defs).is_err(), "an unknown value name must be refused");
    let bogus_app = AdminOp {
        target: AdminTarget::Registry(RegistryTarget {
            hive: RegHive::LocalMachine,
            path: r"SOFTWARE\Policies\BraveSoftware\Brave".into(),
            value: "BlockThirdPartyCookies".into(),
            kind: RegKind::Sz,
        }),
        raw: Some("1".into()),
    };
    assert!(validate(&bogus_app, &defs).is_err(), "a different registry type must be refused");
}

#[test]
fn fake_environment_does_not_touch_the_real_registry() {
    let (env, model) = catalogue();
    let r = RegistryTarget {
        hive: RegHive::CurrentUser,
        path: r"Software\PrivacyPanelTest\DoesNotExist".into(),
        value: "Nope".into(),
        kind: RegKind::Dword,
    };
    let t = Target::Registry(r.clone());
    let msg = "the Windows registry is not available here";
    assert_eq!(t.read_raw(&env).unwrap_err(), msg);
    assert_eq!(t.write_raw(&env, Some("1")).unwrap_err(), msg, "fake environments must not write the real registry");
    assert_eq!(t.snapshot(&env).unwrap_err(), msg);
    assert_eq!(AdminTarget::Registry(r).read(&env).unwrap_err(), msg);

    // No per-app permission rows are invented in a fake environment.
    let permissions = privacy_core::windows::app_permissions(&env);
    assert!(permissions.is_empty(), "app permissions must be empty in a fake environment");

    // Every registry-backed row in the model reports its value as unavailable, not
    // as a guessed On or Off.
    for s in &model.settings {
        let reg = matches!(s.spec.target, Target::Registry(_) | Target::Admin(AdminTarget::Registry(_)));
        if reg {
            assert!(
                matches!(s.current, privacy_core::Current::Unavailable(_)),
                "{}: registry row should be unavailable in a fake environment, got {:?}",
                s.id,
                s.current
            );
        }
    }
}

#[test]
fn windows_env_expands_backslash_profile_paths() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/test-windows-env-expand");
    let env = win_env(&base);
    assert_eq!(env.expand("$APPDATA\\Opera Software\\Opera Stable"), env.config.join("Opera Software\\Opera Stable"));
    assert_eq!(env.expand("$LOCALAPPDATA\\BraveSoftware\\Brave-Browser"), env.data.join("BraveSoftware\\Brave-Browser"));
    assert_eq!(env.expand("$APPDATA/LibreWolf"), env.config.join("LibreWolf"));
    assert_eq!(env.expand("$LOCALAPPDATA"), env.data, "no rest after the variable");
    assert_eq!(env.expand("~\\Documents"), env.home.join("Documents"));
    assert_eq!(env.expand("/Program Files/Waterfox/waterfox.exe"), env.root.join("Program Files/Waterfox/waterfox.exe"));
    assert!(env.is_windows());
}

#[test]
fn every_setting_has_explanations_and_no_long_dashes() {
    let (env, model) = catalogue();
    let mut checked = 0;
    for s in &model.settings {
        checked += 1;
        assert!(!s.title.is_empty(), "{}: empty title", s.id);
        assert!(!s.explanation.is_empty(), "{}: empty explanation", s.id);
        let about = s.about.as_deref().unwrap_or("");
        assert!(!about.is_empty(), "{}: no \"What is this?\" text", s.id);
        assert!(model.app(&s.app_id).is_some(), "{}: app {} is not in the app list", s.id, s.app_id);
        for text in [&s.title, &s.explanation, about] {
            assert!(!has_long_dash(text), "{}: long dash in \"{text}\"", s.id);
        }
        match &s.kind {
            Kind::Bool | Kind::Choice(_) => {
                let change = describe::change(env, s).unwrap_or_else(|| panic!("{}: no change description", s.id));
                assert!(!change.trim().is_empty(), "{}: empty change description", s.id);
                assert!(!has_long_dash(&change), "{}: long dash in change description", s.id);
                if let Kind::Choice(opts) = &s.kind {
                    assert!(opts.len() >= 2, "{}: a choice with fewer than two options", s.id);
                    for o in opts {
                        assert!(!o.label.is_empty() && !has_long_dash(&o.label), "{}: bad choice label {}", s.id, o.label);
                    }
                    for (v, _) in &s.spec.map.entries {
                        match v {
                            Value::Choice(id) => {
                                assert!(opts.iter().any(|o| &o.id == id), "{}: choice {id} has no label", s.id)
                            }
                            other => panic!("{}: choice setting maps {other:?}", s.id),
                        }
                    }
                    if let Some(Value::Choice(def)) = &s.spec.default {
                        assert!(opts.iter().any(|o| &o.id == def), "{}: default {def} has no label", s.id);
                    }
                    if let Some(Value::Choice(rec)) = &s.recommended {
                        assert!(opts.iter().any(|o| &o.id == rec), "{}: recommended {rec} has no label", s.id);
                    }
                } else if let Some(rec) = &s.recommended {
                    assert!(s.spec.map.raw_for(rec).is_some(), "{}: recommended value is not in the value map", s.id);
                }
                if let Some(def) = &s.spec.default {
                    assert!(s.spec.map.raw_for(def).is_some(), "{}: default value is not in the value map", s.id);
                }
            }
            Kind::Info | Kind::Action(_) => {
                assert!(describe::change(env, s).is_none(), "{}: read-only row has a change description", s.id);
            }
        }
    }
    assert!(checked > 100, "only {checked} Windows rows were checked");
    for a in &model.apps {
        assert!(!a.name.is_empty() && !has_long_dash(&a.name), "app {}: bad name", a.id);
        if let Some(about) = &a.about {
            assert!(!about.is_empty() && !has_long_dash(about), "app {}: bad about text", a.id);
        }
    }
}
