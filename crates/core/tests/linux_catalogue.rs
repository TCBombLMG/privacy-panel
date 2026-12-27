//! The Linux catalogue, checked on every platform against a fake home and root:
//! Firefox-family and Chromium-family browsers per profile, the built-in TOML apps,
//! Flatpak sandbox permissions, optional browser policies for all users, system
//! services and NetworkManager, logs, core dumps and distribution telemetry.
//! Also checks that every row has a plain-words explanation, that nothing is offered
//! for an app Privacy Panel knows nothing about, and that no text has a long dash.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use privacy_core::admin::{admin_defs, AdminTarget};
use privacy_core::describe;
use privacy_core::providers::collect_linux;
use privacy_core::target::Target;
use privacy_core::{AppSource, Env, Kind, Model, Section, Setting, Value};

fn put(p: &Path, text: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

fn desktop(env: &Env, id: &str, name: &str, exec: &str) {
    put(
        &env.sys("/usr/share/applications").join(format!("{id}.desktop")),
        &format!("[Desktop Entry]\nType=Application\nName={name}\nExec={exec}\nIcon={id}\nComment=Settings and privacy of {name}\n"),
    );
}

fn binary(env: &Env, name: &str) {
    put(&env.sys("/usr/bin").join(name), "");
}

fn mozilla_profile(env: &Env, dir: &str, pid: &str) {
    let base = env.expand(dir);
    put(
        &base.join("profiles.ini"),
        &format!("[Profile0]\nName=default\nIsRelative=1\nPath={pid}\nDefault=1\n"),
    );
    put(&base.join(pid).join("prefs.js"), "// Mozilla User Preferences\n");
}

fn chromium_profile(env: &Env, dir: &str, pid: &str) {
    let base = env.expand(dir);
    put(&base.join("Local State"), "{}\n");
    put(&base.join(pid).join("Preferences"), "{}\n");
}

fn build() -> (Env, Model) {
    let b = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/test-linux-catalogue");
    let _ = fs::remove_dir_all(&b);
    let env = Env::for_test(&b);

    // Desktop entries and programs in the fake root: the browsers, the built-in TOML
    // apps, NetworkManager and systemd, plus one app Privacy Panel knows nothing about.
    let entries: &[(&str, &str, &str)] = &[
        ("firefox", "Firefox", "firefox %u"),
        ("librewolf", "LibreWolf", "librewolf %u"),
        ("floorp", "Floorp", "floorp %u"),
        ("waterfox", "Waterfox", "waterfox %u"),
        ("zen", "Zen Browser", "zen %u"),
        ("thunderbird", "Thunderbird", "thunderbird %u"),
        ("brave-browser", "Brave", "brave-browser %U"),
        ("google-chrome", "Google Chrome", "google-chrome-stable %U"),
        ("chromium", "Chromium", "chromium %U"),
        ("vivaldi-stable", "Vivaldi", "vivaldi-stable %U"),
        ("microsoft-edge", "Microsoft Edge", "microsoft-edge-stable %U"),
        ("opera", "Opera", "opera %U"),
        ("org.example.Unknown", "Unknown Example App", "unknown-example %U"),
    ];
    for (id, name, exec) in entries {
        desktop(&env, id, name, exec);
    }
    for b in [
        "firefox", "brave", "google-chrome", "chromium", "microsoft-edge",
        "NetworkManager", "systemctl",
        "vlc", "libreoffice", "gimp", "audacity", "transmission-gtk", "heroic", "filezilla", "code", "codium",
    ] {
        binary(&env, b);
    }

    for (dir, pid) in [
        ("$XDG_CONFIG_HOME/mozilla/firefox", "fx.default"),
        ("~/.librewolf", "lw.default"),
        ("~/.floorp", "fp.default"),
        ("~/.waterfox", "wf.default"),
        ("~/.zen", "zen.default"),
        ("$XDG_CONFIG_HOME/thunderbird", "tb.default"),
    ] {
        mozilla_profile(&env, dir, pid);
    }
    for (dir, pid) in [
        ("$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser", "Default"),
        ("$XDG_CONFIG_HOME/google-chrome", "Default"),
        ("$XDG_CONFIG_HOME/chromium", "Default"),
        ("$XDG_CONFIG_HOME/vivaldi", "Default"),
        ("$XDG_CONFIG_HOME/microsoft-edge", "Default"),
        ("$XDG_CONFIG_HOME/opera", "Default"),
    ] {
        chromium_profile(&env, dir, pid);
    }

    // A Flatpak with a typical set of requested permissions.
    put(
        &env.data.join("flatpak/app/org.example.Paint/current/active/metadata"),
        "[Application]\nname=org.example.Paint\nruntime=org.freedesktop.Platform/x86_64/24.08\n\n\
         [Context]\nshared=network;ipc;\nsockets=x11;wayland;pulseaudio;\ndevices=all;\nfilesystems=home;xdg-download:ro;\n",
    );

    // Files that make the distribution telemetry settings apply.
    for f in ["/etc/popularity-contest.conf", "/etc/default/motd-news", "/etc/default/apport", "/etc/whoopsie"] {
        put(&env.sys(f), "# test\n");
    }

    let model = collect_linux(&env);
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

#[test]
fn firefox_family_browsers_have_profile_settings() {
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
    for app in ["firefox", "librewolf", "floorp", "waterfox", "zen"] {
        assert!(model.app(app).is_some(), "{app} app is missing");
        for key in keys {
            let suffix = format!(".{key}");
            let s = model
                .settings_for_app(app)
                .find(|s| s.id.contains('@') && s.id.ends_with(&suffix))
                .unwrap_or_else(|| panic!("{app}: no profile setting ending in {key}"));
            assert_eq!(s.section, Section::Browsers, "{}", s.id);
            assert!(s.group.as_deref().is_some_and(|g| g.starts_with("Profile:")), "{}", s.id);
            let editable = matches!(s.kind, Kind::Bool | Kind::Choice(_));
            assert!(editable, "{} is not editable", s.id);
            assert!(!s.requires_closed.is_empty(), "{} does not ask to close the browser first", s.id);
        }
        let trr = model.settings_for_app(app).find(|s| s.id.ends_with(".trr")).unwrap();
        assert!(matches!(trr.kind, Kind::Choice(_)), "{app}: DNS over HTTPS is not a choice");
        assert!(trr.spec.map.entries.len() >= 4, "{app}: DNS over HTTPS has too few choices");
        let target = matches!(trr.spec.target, Target::MozPref { .. });
        assert!(target, "{app}: DNS over HTTPS is not a Mozilla preference");
    }

    // Thunderbird has its own mail settings in the Applications section, and no DNS over
    // HTTPS row.
    assert!(model.app("thunderbird").is_some(), "thunderbird app is missing");
    for key in [
        "datareporting.healthreport.uploadEnabled",
        "mailnews.message_display.disable_remote_image",
        "mailnews.start_page.enabled",
        "mailnews.headers.sendUserAgent",
        "privacy.donottrackheader.enabled",
    ] {
        let suffix = format!(".{key}");
        let s = model
            .settings_for_app("thunderbird")
            .find(|s| s.id.contains('@') && s.id.ends_with(&suffix))
            .unwrap_or_else(|| panic!("thunderbird: no profile setting ending in {key}"));
        assert_eq!(s.section, Section::Applications, "{}", s.id);
        assert!(!s.requires_closed.is_empty(), "{} does not ask to close Thunderbird first", s.id);
    }
    assert!(!model.settings_for_app("thunderbird").any(|s| s.id.ends_with(".trr")));
}

#[test]
fn chromium_family_browsers_have_profile_settings() {
    let (_, model) = catalogue();
    for app in ["brave", "google-chrome", "chromium", "vivaldi", "microsoft-edge", "opera"] {
        assert!(model.app(app).is_some(), "{app} app is missing");
        for id in [format!("{app}.metrics"), format!("{app}.background")] {
            let s = setting(model, &id);
            assert_eq!(s.section, Section::Browsers, "{id}");
            assert_eq!(s.group.as_deref(), Some("Whole browser"), "{id}");
            assert!(matches!(s.kind, Kind::Bool), "{id}");
            assert!(matches!(s.spec.target, Target::Json { .. }), "{id}");
            assert!(!s.requires_closed.is_empty(), "{id}");
        }
        for key in ["suggest", "errorpages", "spelling", "prediction", "webrtc", "cookies"] {
            let id = format!("{app}@Default.{key}");
            let s = setting(model, &id);
            assert_eq!(s.section, Section::Browsers, "{id}");
            assert!(s.group.as_deref().is_some_and(|g| g.starts_with("Profile: Default")), "{id}");
            let editable = matches!(s.kind, Kind::Bool | Kind::Choice(_));
            assert!(editable, "{id} is not editable");
            assert!(matches!(s.spec.target, Target::Json { .. }), "{id}");
            assert!(!s.requires_closed.is_empty(), "{id}");
            assert!(s.spec.map.entries.len() >= 2, "{id}");
        }

        // Brave's own settings are there for Brave and for no other browser.
        let brave = app == "brave";
        for id in [format!("{app}.p3a"), format!("{app}.stats")] {
            assert_eq!(model.setting(&id).is_some(), brave, "{id}");
        }
        for key in ["webdiscovery", "sponsored"] {
            let id = format!("{app}@Default.{key}");
            assert_eq!(model.setting(&id).is_some(), brave, "{id}");
        }
    }
    let cookies = setting(model, "brave@Default.cookies");
    assert!(matches!(cookies.kind, Kind::Choice(_)), "third-party cookies is not a choice");
}

#[test]
fn builtin_toml_apps_are_present_with_their_settings() {
    let (_, model) = catalogue();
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
        ("gimp", &["gimp.check-updates"]),
        ("audacity", &["audacity.updates"]),
        (
            "transmission",
            &[
                "transmission.dht",
                "transmission.pex",
                "transmission.lpd",
                "transmission.encryption",
                "transmission.blocklist",
            ],
        ),
        ("heroic", &["heroic.analytics"]),
        ("filezilla", &["filezilla.kiosk"]),
        ("vscode", &["vscode.telemetry", "vscode.experiments", "vscode.nlsearch", "vscode.npm"]),
        ("vscodium", &["vscodium.telemetry", "vscodium.experiments", "vscodium.nlsearch", "vscodium.npm"]),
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
    assert!(matches!(setting(model, "filezilla.kiosk").kind, Kind::Choice(_)));
}

#[test]
fn flatpak_sandbox_permissions_and_unknown_apps() {
    let (_, model) = catalogue();
    let app_id = "org.example.Paint";
    let app = model.app(app_id).expect("Flatpak app is missing");
    assert_eq!(app.source, AppSource::Flatpak);
    assert_eq!(app.sandbox_id.as_deref(), Some(app_id));
    for id in [
        "flatpak.org.example.Paint.shared.network",
        "flatpak.org.example.Paint.sockets.x11",
        "flatpak.org.example.Paint.sockets.pulseaudio",
        "flatpak.org.example.Paint.devices.all",
        "flatpak.org.example.Paint.filesystems.home",
        "flatpak.org.example.Paint.filesystems.xdg-download",
    ] {
        let s = setting(model, id);
        assert_eq!(s.app_id, app_id, "{id}");
        assert_eq!(s.section, Section::Sandbox, "{id}");
        assert!(matches!(s.kind, Kind::Bool), "{id}");
        assert!(matches!(s.spec.target, Target::Flatpak { .. }), "{id}");
        assert_eq!(s.spec.map.raw_for(&Value::Bool(true)), Some(Some("on".to_string())), "{id}");
        assert_eq!(s.spec.map.raw_for(&Value::Bool(false)), Some(Some("off".to_string())), "{id}");
    }
    // Sandbox plumbing that Flatpak always adds is not shown as a privacy choice.
    assert!(model.setting("flatpak.org.example.Paint.sockets.wayland").is_none());
    assert!(model.setting("flatpak.org.example.Paint.shared.ipc").is_none());

    // An installed app Privacy Panel knows nothing about is listed, with no settings
    // invented for it.
    let unknown = model.app("org.example.Unknown").expect("unknown app is not listed");
    assert_eq!(unknown.name, "Unknown Example App");
    assert_eq!(unknown.source, AppSource::Native);
    assert_eq!(model.settings_for_app("org.example.Unknown").count(), 0);
}

#[test]
fn system_services_and_all_user_policies() {
    let (_, model) = catalogue();

    // The table itself names every service, NetworkManager, log, core dump and
    // distribution telemetry setting. The helper whitelist is built from the same table.
    let defs = admin_defs();
    let def_ids: Vec<&str> = defs.iter().map(|d| d.id.as_str()).collect();
    for id in [
        "unit.avahi", "unit.cups-browsed", "unit.bluetooth", "unit.sshd", "unit.ssh",
        "unit.modemmanager", "unit.pkgstats", "unit.apport", "unit.whoopsie", "unit.abrtd",
        "unit.geoclue",
        "nm.wifi-mac", "nm.eth-mac", "nm.scan-rand", "nm.connectivity", "nm.dhcp4-hostname",
        "nm.dhcp6-hostname", "nm.ip6-privacy",
        "journald.storage", "journald.retention", "coredump.storage",
        "popcon", "motd-news", "apport.enabled", "whoopsie.report",
    ] {
        assert!(def_ids.contains(&id), "admin_defs() has no {id}");
        let d = defs.iter().find(|d| d.id == id).unwrap();
        assert!(matches!(d.kind, Kind::Bool | Kind::Choice(_)), "{id} is not editable");
        assert!(!has_long_dash(&d.title) && !has_long_dash(&d.explanation), "{id}: long dash");
    }
    // GeoClue is started on demand, so turning it off masks it instead of disabling it.
    let geoclue = defs.iter().find(|d| d.id == "unit.geoclue").unwrap();
    assert_eq!(geoclue.map.raw_for(&Value::Bool(false)), Some(Some("masked".into())));
    assert!(matches!(geoclue.target, AdminTarget::Unit { .. }));

    // In a fake environment that is not live, service states cannot be read, so the
    // service rows are left out instead of guessed.
    assert!(!model.settings.iter().any(|s| s.id.starts_with("unit.")), "unit rows shown without systemd");

    // The settings that only depend on installed programs and files are shown.
    for (id, app, section) in [
        ("nm.wifi-mac", "networkmanager", Section::Network),
        ("nm.eth-mac", "networkmanager", Section::Network),
        ("nm.scan-rand", "networkmanager", Section::Network),
        ("nm.connectivity", "networkmanager", Section::Network),
        ("nm.dhcp4-hostname", "networkmanager", Section::Network),
        ("nm.dhcp6-hostname", "networkmanager", Section::Network),
        ("nm.ip6-privacy", "networkmanager", Section::Network),
        ("journald.storage", "system-logs", Section::System),
        ("journald.retention", "system-logs", Section::System),
        ("coredump.storage", "system-logs", Section::System),
        ("popcon", "distro-telemetry", Section::System),
        ("motd-news", "distro-telemetry", Section::System),
        ("apport.enabled", "distro-telemetry", Section::System),
        ("whoopsie.report", "distro-telemetry", Section::System),
    ] {
        let s = setting(model, id);
        assert_eq!(s.app_id, app, "{id}");
        assert_eq!(s.section, section, "{id}");
        let admin = matches!(s.spec.target, Target::Admin(_));
        assert!(admin, "{id} is not an administrator setting");
    }

    // Optional policies for all users cover Firefox, Brave, Chrome, Chromium and Edge.
    let chromium_policies = [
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
    let firefox_policies = [
        "policies.DisableTelemetry",
        "policies.DisableFirefoxStudies",
        "policies.DisablePocket",
        "policies.FirefoxSuggest.SponsoredSuggestions",
        "policies.FirefoxSuggest.ImproveSuggest",
        "policies.NetworkPrediction",
        "policies.CaptivePortal",
        "policies.EnableTrackingProtection.Value",
    ];
    let brave_policies = [
        "BraveP3AEnabled",
        "BraveStatsPingEnabled",
        "BraveWebDiscoveryEnabled",
        "BraveRewardsDisabled",
        "BraveWalletDisabled",
        "BraveVPNDisabled",
        "BraveAIChatEnabled",
        "BraveNewsDisabled",
    ];
    let mut expected: Vec<(String, &str)> = Vec::new();
    for name in firefox_policies {
        expected.push((format!("policy.firefox.{name}"), "firefox"));
    }
    for app in ["brave", "google-chrome", "chromium", "microsoft-edge"] {
        for name in chromium_policies {
            expected.push((format!("policy.{app}.{name}"), app));
        }
    }
    for name in brave_policies {
        expected.push((format!("policy.brave.{name}"), "brave"));
    }
    for (id, app) in &expected {
        let s = setting(model, id);
        assert_eq!(s.app_id, *app, "{id}");
        assert_eq!(s.section, Section::Browsers, "{id}");
        assert_eq!(s.group.as_deref(), Some("Policies for all users"), "{id}");
        assert!(matches!(s.kind, Kind::Bool), "{id}");
        assert!(matches!(s.spec.target, Target::Admin(AdminTarget::Json { .. })), "{id}");
        // Off always removes the policy, so nothing is locked in either direction.
        assert_eq!(s.spec.map.raw_for(&Value::Bool(false)), Some(None), "{id}");
        let about = s.about.as_deref().unwrap_or("");
        assert!(about.contains(privacy_core::about::POLICY_NOTE), "{id}: policy note missing");
    }
    let policy_rows = model.settings.iter().filter(|s| s.id.starts_with("policy.")).count();
    assert_eq!(policy_rows, expected.len(), "unexpected policy rows");
}

#[test]
fn every_setting_has_explanations_and_no_long_dashes() {
    let (env, model) = catalogue();
    let mut checked = 0;
    for s in &model.settings {
        // On a Windows host the shared admin table also has Windows rows in the model;
        // those belong to the Windows catalogue tests.
        if s.id.starts_with("win.") {
            continue;
        }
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
    assert!(checked > 100, "only {checked} Linux rows were checked");
    for a in &model.apps {
        assert!(!a.name.is_empty() && !has_long_dash(&a.name), "app {}: bad name", a.id);
        if let Some(about) = &a.about {
            assert!(!about.is_empty() && !has_long_dash(about), "app {}: bad about text", a.id);
        }
    }
}
