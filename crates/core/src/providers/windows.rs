//! Windows provider: browsers and mail clients per profile, the built-in TOML apps,
//! other installed apps, browser policies for all users, Windows Settings switches
//! (HKCU), Group Policy and device rules (HKLM, through the elevated helper), services,
//! logs and per-app ConsentStore permissions.

use std::collections::BTreeMap;
use std::path::Path;

use crate::admin::AdminTarget;
use crate::model::{App, Current, Kind, Section, Setting, Spec, Value, ValueMap};
use crate::providers::{browsers, declarative, setting, system_app, Collector};
use crate::target::{RegHive, RegKind, RegistryTarget, Target};
use crate::windows::{
    self, Map, WinDef, LOGS_APP, PERMISSIONS_APP, POLICY_APP, SERVICES_APP, SETTINGS_APP,
};

const PERM_GROUP: &str = "App permissions (this account)";
const INSTALLED_ABOUT: &str = "An app installed on this computer. Privacy Panel found it through its Start menu shortcut and knows no privacy settings for it, so nothing is guessed or offered.";

fn target_for(d: &WinDef) -> Target {
    let r = windows::registry_target(d);
    match d.hive {
        RegHive::CurrentUser => Target::Registry(r),
        RegHive::LocalMachine => Target::Admin(AdminTarget::Registry(r)),
    }
}

/// Build a setting from a catalogue row. The bits that differ per row (kind, map,
/// default, recommended) come from `windows::model_parts`.
fn row_setting(d: &WinDef) -> Setting {
    let (kind, map, default, recommended) = windows::model_parts(d);
    let mut s = setting(d.id, d.app, d.section, d.category, d.title, d.explanation);
    if !d.group.is_empty() {
        s.group = Some(d.group.to_string());
    }
    s.kind = kind;
    s.spec = Spec { target: target_for(d), map, default, companions: windows::companions(d) };
    s.recommended = recommended;
    s.current = Current::Unavailable("Not read yet".into());
    s
}

fn user_settings(c: &mut Collector) {
    for d in windows::user_defs() {
        c.add(row_setting(d));
    }
}

fn policy_settings(c: &mut Collector) {
    for d in windows::DEFS.iter().filter(|d| d.hive == RegHive::LocalMachine) {
        // Browser policies are shown only for a browser found on this computer.
        if matches!(d.map, Map::Policy { .. }) && !c.has_app(d.app) {
            continue;
        }
        c.add(row_setting(d));
    }
}

/// Per-app switches live under ConsentStore\<capability>\[NonPackaged\]\<app>\Value.
/// The value is read and written as text, "Allow" or "Deny".
fn app_permission_settings(c: &mut Collector) {
    for p in windows::app_permissions(c.env) {
        let rt = RegistryTarget {
            hive: RegHive::CurrentUser,
            path: p.path.clone(),
            value: "Value".into(),
            kind: RegKind::Sz,
        };
        let mut s = setting(
            p.id.clone(),
            PERMISSIONS_APP,
            Section::Permissions,
            p.category,
            p.title.clone(),
            format!(
                "This is the per-app {} switch Windows keeps for {}. Turning it off denies the app while leaving every other app's choice alone.",
                p.capability_title.to_lowercase(),
                if p.packaged { "the packaged app" } else { "the desktop program" }
            ),
        );
        s.group = Some(PERM_GROUP.to_string());
        s.kind = Kind::Bool;
        s.spec = Spec {
            target: Target::Registry(rt),
            map: ValueMap::bool("Allow", "Deny"),
            default: Some(Value::Bool(true)),
            companions: vec![],
        };
        s.recommended = None;
        s.current = Current::Unavailable("Not read yet".into());
        c.add(s);
    }
}

/// Start menu shortcuts that are not the app itself.
const SKIP_SHORTCUTS: &[&str] = &[
    "uninstall", "help", "documentation", "docs", "readme", "release notes", "license",
    "website", "homepage", "manual", "user guide", "what's new", "check for updates",
    "repair",
];

fn collect_shortcuts(dir: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_shortcuts(&p, out);
        } else if p.extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case("lnk")) {
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { continue };
            let name = stem.trim();
            let lower = name.to_lowercase();
            if name.is_empty() || SKIP_SHORTCUTS.iter().any(|w| lower.contains(w)) {
                continue;
            }
            out.entry(lower).or_insert_with(|| name.to_string());
        }
    }
}

/// True when a Start menu shortcut belongs to an app Privacy Panel already lists
/// (browsers, TOML apps, system areas), including shortcuts like "Firefox Private
/// Browsing" or "LibreWolf (Safe Mode)".
fn known_shortcut(lower: &str, apps: &[App]) -> bool {
    apps.iter().any(|a| {
        let n = a.name.to_lowercase();
        lower == n
            || lower.starts_with(&format!("{n} ("))
            || lower.starts_with(&format!("{n} - "))
            || lower.starts_with(&format!("{n} private"))
            || lower.starts_with(&format!("{n} safe mode"))
    })
}

/// Every other app with a Start menu shortcut (all users and this account), listed
/// with no settings of its own.
fn start_menu_apps(c: &mut Collector) {
    let mut names = BTreeMap::new();
    collect_shortcuts(&c.env.sys("/ProgramData/Microsoft/Windows/Start Menu/Programs"), &mut names);
    collect_shortcuts(&c.env.config.join("Microsoft/Windows/Start Menu/Programs"), &mut names);
    let mut listed = Vec::new();
    for (lower, name) in names {
        if known_shortcut(&lower, &c.apps) || listed.iter().any(|(l, _)| *l == lower) {
            continue;
        }
        let hash = windows::fnv1a(format!("startmenu:{lower}").as_bytes());
        let id = format!("win.app.{hash:016x}");
        let mut app = c.known_app(&id, &name, "application-x-executable", &[], &[]);
        app.about = Some(INSTALLED_ABOUT.to_string());
        listed.push((lower, id));
        c.app(app);
    }
}

pub fn collect(c: &mut Collector) {
    c.app(system_app(
        SETTINGS_APP,
        "Windows Settings",
        "preferences-system",
        "Privacy switches from Settings, stored for your account.",
    ));
    c.app(system_app(
        POLICY_APP,
        "Group Policy",
        "preferences-system",
        "Privacy policies for every account, stored in HKEY_LOCAL_MACHINE. A domain policy can override them.",
    ));
    c.app(system_app(
        SERVICES_APP,
        "Services and network",
        "applications-system",
        "Background services and network protocols that can report or accept connections.",
    ));
    c.app(system_app(
        PERMISSIONS_APP,
        "App permissions",
        "preferences-desktop-permissions",
        "Permission switches for this account, for each app and for every account on this computer.",
    ));
    c.app(system_app(
        LOGS_APP,
        "Crash dumps and logs",
        "utilities-log-viewer",
        "Crash dumps Windows keeps on this computer.",
    ));

    browsers::collect_windows(c);
    declarative::collect(c);
    start_menu_apps(c);
    user_settings(c);
    policy_settings(c);
    app_permission_settings(c);
}
