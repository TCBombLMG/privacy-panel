//! Windows privacy catalogue: Settings (HKCU), Group Policy and device rules (HKLM).
//!
//! Nothing here writes by itself. User rows become `Target::Registry`; all-users rows
//! become `Target::Admin(AdminTarget::Registry)` and are checked against the same
//! whitelist logic as the Linux helper, then applied only after UAC approval.

use crate::admin::{AdminDef, AdminTarget, Condition};
use crate::env::Env;
use crate::model::{Category as C, ChoiceOpt, Companion, Kind, Section as S, Value, ValueMap};
use crate::target::{RegHive, RegKind, RegistryTarget, Target};

pub const SETTINGS_APP: &str = "windows-settings";
pub const POLICY_APP: &str = "windows-policy";
pub const SERVICES_APP: &str = "windows-services";
pub const PERMISSIONS_APP: &str = "windows-permissions";
pub const LOGS_APP: &str = "windows-logs";

pub struct WinDef {
    pub id: &'static str,
    pub app: &'static str,
    pub section: S,
    pub category: C,
    pub title: &'static str,
    pub explanation: &'static str,
    pub hive: RegHive,
    pub key: &'static str,
    pub value: &'static str,
    pub kind: RegKind,
    pub map: Map,
    /// Empty means no sub-heading inside the app.
    pub group: &'static str,
    /// More DWORD values in the same key that are written together with the main value,
    /// in the same On/Off state (a companion value).
    pub extra: &'static [ExtraVal],
}

/// One companion value: `on` and `off` are the raw values for the row's On and Off.
pub struct ExtraVal {
    pub value: &'static str,
    pub on: &'static str,
    pub off: &'static str,
}

pub enum Map {
    /// On writes `on`, Off writes `off`.
    Bool { on: &'static str, off: &'static str, default: Option<bool>, rec: Option<bool> },
    /// Each option is (id, label, raw). Raw is always written explicitly.
    Choice {
        opts: &'static [(&'static str, &'static str, &'static str)],
        default: Option<&'static str>,
        rec: Option<&'static str>,
    },
    /// An optional browser policy locked for every user. On writes `on` (the value
    /// that enforces the privacy rule); Off removes the value so the browser's own
    /// setting applies again.
    Policy { on: &'static str },
}

const fn b(on: &'static str, off: &'static str, default: Option<bool>, rec: Option<bool>) -> Map {
    Map::Bool { on, off, default, rec }
}

const fn pol(on: &'static str) -> Map {
    Map::Policy { on }
}

const fn ch(
    opts: &'static [(&'static str, &'static str, &'static str)],
    default: Option<&'static str>,
    rec: Option<&'static str>,
) -> Map {
    Map::Choice { opts, default, rec }
}

macro_rules! wdx {
    ($id:expr, $app:expr, $sec:expr, $cat:expr, $title:expr, $expl:expr, $hive:expr, $key:expr, $val:expr, $kind:expr, $map:expr, $group:expr, $extra:expr) => {
        WinDef {
            id: $id,
            app: $app,
            section: $sec,
            category: $cat,
            title: $title,
            explanation: $expl,
            hive: $hive,
            key: $key,
            value: $val,
            kind: $kind,
            map: $map,
            group: $group,
            extra: $extra,
        }
    };
}

macro_rules! wd {
    ($id:expr, $app:expr, $sec:expr, $cat:expr, $title:expr, $expl:expr, $hive:expr, $key:expr, $val:expr, $kind:expr, $map:expr, $group:expr) => {
        wdx!($id, $app, $sec, $cat, $title, $expl, $hive, $key, $val, $kind, $map, $group, &[])
    };
}

/// The `win.bpolicy.` rows in `DEFS` are optional browser policies for every user:
/// usage data, suggestions, preloading, WebRTC, third-party cookies, background mode
/// and the Privacy Sandbox. On writes the value that enforces the rule; Off removes it.

const HKCU: RegHive = RegHive::CurrentUser;
const HKLM: RegHive = RegHive::LocalMachine;
const DW: RegKind = RegKind::Dword;
const SZ: RegKind = RegKind::Sz;

const CDM: &str = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
const DC: &str = r"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
const WSEARCH: &str = r"SOFTWARE\Policies\Microsoft\Windows\Windows Search";
const CLOUD: &str = r"SOFTWARE\Policies\Microsoft\Windows\CloudContent";
const APPPRIV: &str = r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy";
const DO: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";
const WER: &str = r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting";
const GAMEDVR: &str = r"SOFTWARE\Policies\Microsoft\Windows\GameDVR";
const APPCOMPAT: &str = r"SOFTWARE\Policies\Microsoft\Windows\AppCompat";
const CS_LOCATION: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
const CS_WEBCAM: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";
const CS_MICROPHONE: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone";
const CS_CONTACTS: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\contacts";
const CS_APPOINTMENTS: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\appointments";
const DCS_LOCATION: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
const DCS_WEBCAM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";
const DCS_MICROPHONE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone";
const DCS_CONTACTS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\contacts";
const DCS_APPOINTMENTS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\appointments";
const LANMAN: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const NCSI: &str = r"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator";
const CRASH: &str = r"SYSTEM\CurrentControlSet\Control\CrashControl";
const FX_POL: &str = r"SOFTWARE\Policies\Mozilla\Firefox";
const FX_SUGGEST: &str = r"SOFTWARE\Policies\Mozilla\Firefox\FirefoxSuggest";
const FX_ETP: &str = r"SOFTWARE\Policies\Mozilla\Firefox\EnableTrackingProtection";
const CHROME_POL: &str = r"SOFTWARE\Policies\Google\Chrome";
const CHROMIUM_POL: &str = r"SOFTWARE\Policies\Chromium";
const EDGE_POL: &str = r"SOFTWARE\Policies\Microsoft\Edge";
const BRAVE_POL: &str = r"SOFTWARE\Policies\BraveSoftware\Brave";

const APP_PRIVACY_OPTS: &[(&str, &str, &str)] = &[
    ("deny", "Force deny for all apps", "0"),
    ("allow", "Force allow for all apps", "1"),
    ("user", "Let each user decide", "2"),
];

/// Group Policy "Configure Report Queue" with "Always queue" writes both ForceQueue = 1
/// (the row's own value) and DisableQueue = 0; disabling that policy writes ForceQueue = 0
/// and DisableQueue = 1. One value without the other is not the documented policy state.
const WER_QUEUE_EXTRA: &[ExtraVal] = &[ExtraVal { value: "DisableQueue", on: "0", off: "1" }];

/// The single source of truth. Current-user rows are Settings; local-machine rows are
/// the Windows equivalent of the Linux admin table.
///
/// Boolean convention: On always means the named feature, permission or service is
/// present or allowed, and Off means it is blocked or turned off. Several policies are
/// negative flags (Disable..., Dont..., DoNot... or Disabled) where the value 1 turns
/// the feature off, so those rows have the raw strings swapped: On writes 0, Off writes
/// 1, and the recommended value is Off. A row titled after a feature must never show
/// "On" while recommending that the feature be turned off.
pub static DEFS: &[WinDef] = &[
    // ---------------------------------------------------------------- Settings (HKCU)
    wd!("win.settings.advertising-id", SETTINGS_APP, S::System, C::Tracking,
        "Advertising ID",
        "Windows gives every user an advertising ID that apps can read to show personalised ads and measure them. Turning this off resets the ID and stops apps from using it for advertising.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", DW, b("1", "0", Some(true), Some(false)), "Advertising and suggestions"),
    wd!("win.settings.tailored-experiences", SETTINGS_APP, S::System, C::Telemetry,
        "Tailored experiences with diagnostic data",
        "Lets Microsoft use your diagnostic data to offer personalised tips, ads and recommendations in Windows and its apps.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", DW, b("1", "0", Some(true), Some(false)), "Diagnostic data and feedback"),
    wd!("win.settings.feedback-frequency", SETTINGS_APP, S::System, C::Telemetry,
        "How often Windows asks for feedback",
        "Windows can pop up feedback requests. Setting this to Never stops the periodic prompts; manual feedback from the Feedback Hub still works.",
        HKCU, r"Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", DW,
        ch(&[("0", "Never", "0"), ("1", "Once", "1"), ("3", "Three times", "3"), ("5", "Five times", "5")], Some("1"), Some("0")), "Diagnostic data and feedback"),
    wd!("win.settings.activity-local", SETTINGS_APP, S::System, C::History,
        "Keep my activity history on this device",
        "Windows 10 stores a list of the apps, files and websites you open so Timeline can show them again later. Windows 11 no longer shows Timeline, but the stored history can remain on the device.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "PublishUserActivities", DW, b("1", "0", Some(true), Some(false)), "Activity history"),
    wd!("win.settings.activity-upload", SETTINGS_APP, S::System, C::Telemetry,
        "Send my activity history to Microsoft",
        "When this is on, Windows uploads your activity history to your Microsoft account so it can be resumed on other devices.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "UploadUserActivities", DW, b("1", "0", Some(true), Some(false)), "Activity history"),
    wd!("win.settings.recent-files", SETTINGS_APP, S::System, C::History,
        "Show recently used files in Start and File Explorer",
        "Windows keeps a per-app list of recently opened files for jump lists, File Explorer Quick access and Start. Turning it off stops new entries from being recorded.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackDocs", DW, b("1", "0", Some(true), Some(false)), "History and recent items"),
    wd!("win.settings.recent-apps", SETTINGS_APP, S::System, C::History,
        "Show most used apps and remember app usage",
        "Lets Windows track which apps you open most often so it can show them first in Start and search.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", DW, b("1", "0", Some(true), Some(false)), "History and recent items"),
    wd!("win.settings.clipboard-history", SETTINGS_APP, S::System, C::History,
        "Keep clipboard history on this device",
        "Clipboard history stores text and images you copy so you can paste older items with Win+V. Passwords and other secrets you copy stay on disk until the history is cleared or the entry is pinned away.",
        HKCU, r"Software\Microsoft\Clipboard", "EnableClipboardHistory", DW, b("1", "0", Some(false), None), "History and recent items"),
    wd!("win.settings.explorer-sync-notifications", SETTINGS_APP, S::System, C::Tracking,
        "Show sync provider notifications in File Explorer",
        "File Explorer can show promotional notifications for Microsoft 365, OneDrive and other sync providers. Turning this off hides those banners.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowSyncProviderNotifications", DW, b("1", "0", Some(true), Some(false)), "Advertising and suggestions"),
    wd!("win.settings.start-suggestions", SETTINGS_APP, S::System, C::Tracking,
        "Suggestions in Start",
        "Windows can show suggested apps, tips and other content in the Start menu based on your activity and Microsoft's content service.",
        HKCU, CDM, "SubscribedContent-338388Enabled", DW, b("1", "0", Some(true), Some(false)), "Advertising and suggestions"),
    wd!("win.settings.tips-suggestions", SETTINGS_APP, S::System, C::Tracking,
        "Tips and suggestions while using Windows",
        "Windows shows tips, tricks and suggestions about its own features at sign-in and while you work.",
        HKCU, CDM, "SubscribedContent-338389Enabled", DW, b("1", "0", Some(true), Some(false)), "Advertising and suggestions"),
    wd!("win.settings.welcome-experience", SETTINGS_APP, S::System, C::Tracking,
        "Windows welcome experience after updates",
        "After some updates Windows shows a full-screen welcome page highlighting new features and Microsoft services.",
        HKCU, CDM, "SubscribedContent-353698Enabled", DW, b("1", "0", Some(true), Some(false)), "Advertising and suggestions"),
    wd!("win.settings.lock-screen-tips", SETTINGS_APP, S::System, C::Tracking,
        "Tips and fun facts on the lock screen",
        "Windows can show tips, tricks and fun facts over the lock screen background.",
        HKCU, CDM, "SubscribedContent-338387Enabled", DW, b("1", "0", Some(true), Some(false)), "Lock screen"),
    wd!("win.settings.lock-screen-spotlight-overlay", SETTINGS_APP, S::System, C::Tracking,
        "Suggestions over the Windows Spotlight lock screen picture",
        "When Windows Spotlight is used, this overlay can show extra information and suggestions on the lock screen.",
        HKCU, CDM, "RotatingLockScreenOverlayEnabled", DW, b("1", "0", Some(true), Some(false)), "Lock screen"),
    wd!("win.settings.suggested-apps", SETTINGS_APP, S::System, C::Tracking,
        "Automatically install suggested apps",
        "Windows can silently install promoted apps and games from the Microsoft Store. Turning this off stops new automatic installs; it does not uninstall apps that are already there.",
        HKCU, CDM, "SilentInstalledAppsEnabled", DW, b("1", "0", Some(true), Some(false)), "Advertising and suggestions"),
    wd!("win.settings.web-search", SETTINGS_APP, S::System, C::Tracking,
        "Web results in Windows Search",
        "When you type in the Start menu or search box, Windows can send the text to Bing and show web results and ads alongside local results.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", DW, b("1", "0", Some(true), Some(false)), "Search and Cortana"),
    wd!("win.settings.search-highlights", SETTINGS_APP, S::System, C::Tracking,
        "Search highlights",
        "Search highlights add rotating illustrations, trivia and Microsoft news to the Windows search box. They are fetched from Microsoft's servers.",
        HKCU, r"Software\Microsoft\Windows\CurrentVersion\SearchSettings", "IsDynamicSearchBoxEnabled", DW, b("1", "0", Some(true), Some(false)), "Search and Cortana"),
    wd!("win.settings.game-dvr-user", SETTINGS_APP, S::System, C::Sharing,
        "Record game clips and screenshots (Game DVR)",
        "Game DVR records the last moments of gameplay in the background, shows the Game Bar and can upload clips. Turning it off also reduces background capture work; the Game Bar itself may still open with Win+G.",
        HKCU, r"System\GameConfigStore", "GameDVR_Enabled", DW, b("1", "0", Some(true), Some(false)), "Game Bar and capture"),
    wd!("win.settings.location-account", SETTINGS_APP, S::Permissions, C::Location,
        "Location access for this account",
        "The per-account switch used by Settings > Privacy & security > Location. Apps cannot ask for your location while it is off.",
        HKCU, CS_LOCATION, "Value", SZ, b("Allow", "Deny", Some(true), Some(false)), "Permission switches (this account)"),
    wd!("win.settings.camera-account", SETTINGS_APP, S::Permissions, C::Sharing,
        "Camera access for this account",
        "The per-account switch used by Settings > Privacy & security > Camera. Apps cannot open the camera while it is off.",
        HKCU, CS_WEBCAM, "Value", SZ, b("Allow", "Deny", Some(true), Some(false)), "Permission switches (this account)"),
    wd!("win.settings.microphone-account", SETTINGS_APP, S::Permissions, C::Sharing,
        "Microphone access for this account",
        "The per-account switch used by Settings > Privacy & security > Microphone. Apps cannot record sound while it is off.",
        HKCU, CS_MICROPHONE, "Value", SZ, b("Allow", "Deny", Some(true), Some(false)), "Permission switches (this account)"),
    wd!("win.settings.contacts-account", SETTINGS_APP, S::Permissions, C::Sharing,
        "Contacts access for this account",
        "Lets apps ask for access to the contacts stored for this account. The per-app switches are in Settings > Privacy & security > Contacts.",
        HKCU, CS_CONTACTS, "Value", SZ, b("Allow", "Deny", Some(true), None), "Permission switches (this account)"),
    wd!("win.settings.calendar-account", SETTINGS_APP, S::Permissions, C::Sharing,
        "Calendar access for this account",
        "Lets apps ask for access to your calendar. The per-app switches are in Settings > Privacy & security > Calendar.",
        HKCU, CS_APPOINTMENTS, "Value", SZ, b("Allow", "Deny", Some(true), None), "Permission switches (this account)"),

    // ---------------------------------------------------------------- Group Policy (HKLM)
    wd!("win.gpo.telemetry", POLICY_APP, S::System, C::Telemetry,
        "Diagnostic data level",
        "Sets how much diagnostic data Windows sends to Microsoft. Security (0) is only honoured on Enterprise, Education and IoT editions; Home and Pro enforce at least Required (1). Optional (3) includes the most data. Applies after the policy refreshes, and a domain policy can override it.",
        HKLM, DC, "AllowTelemetry", DW,
        ch(&[("0", "Security (off, Enterprise only)", "0"), ("1", "Required (basic)", "1"), ("2", "Enhanced (legacy)", "2"), ("3", "Optional (full)", "3")], Some("1"), Some("0")), "Group Policy (all users)"),
    wd!("win.gpo.device-name-diagnostics", POLICY_APP, S::System, C::Telemetry,
        "Include the device name in diagnostic data",
        "Diagnostic events can carry the computer's name. On a laptop named after its owner, that can identify the person in telemetry.",
        HKLM, DC, "AllowDeviceNameInDiagnosticData", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.feedback-notifications", POLICY_APP, S::System, C::Telemetry,
        "Windows feedback notifications",
        "Allows Windows to show periodic feedback requests. Off is stored as DoNotShowFeedbackNotifications = 1.",
        HKLM, DC, "DoNotShowFeedbackNotifications", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.cortana", POLICY_APP, S::System, C::Tracking,
        "Cortana",
        "Allows the Cortana assistant. On Windows 11 the separate Cortana app is retired, but this policy can still affect search and consent settings carried over from Windows 10.",
        HKLM, WSEARCH, "AllowCortana", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.search-location", POLICY_APP, S::System, C::Location,
        "Let Windows Search use your location",
        "Allows the search box to tailor local results (weather, nearby places, local news) with your location.",
        HKLM, WSEARCH, "AllowSearchToUseLocation", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.search-web", POLICY_APP, S::System, C::Tracking,
        "Web results in Windows Search",
        "Controls the DisableWebSearch policy. Off writes DisableWebSearch = 1, which stops the search box from sending queries to Bing. This is the all-users policy equivalent of the per-user setting above.",
        HKLM, WSEARCH, "DisableWebSearch", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.connected-search-web", POLICY_APP, S::System, C::Tracking,
        "Connected search uses the web",
        "The older ConnectedSearchUseWeb policy. Off keeps search results on the local computer. Some Windows 11 builds read DisableWebSearch instead, so both are listed.",
        HKLM, WSEARCH, "ConnectedSearchUseWeb", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.cloud-search", POLICY_APP, S::System, C::Tracking,
        "Search across Microsoft cloud content",
        "Lets Windows Search include Outlook mail, OneDrive files, SharePoint and Teams content from your Microsoft account.",
        HKLM, WSEARCH, "AllowCloudSearch", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.search-highlights", POLICY_APP, S::System, C::Tracking,
        "Search highlights and dynamic content",
        "Controls the EnableDynamicContentInWSB policy, which allows Windows to download search highlights and other changing content for the search box.",
        HKLM, WSEARCH, "EnableDynamicContentInWSB", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.consumer-features", POLICY_APP, S::System, C::Tracking,
        "Microsoft consumer features",
        "Windows uses Microsoft consumer features to install suggested apps and games automatically and to show tips and advertisements tied to them. Turning this off writes DisableWindowsConsumerFeatures = 1.",
        HKLM, CLOUD, "DisableWindowsConsumerFeatures", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.cloud-content", POLICY_APP, S::System, C::Tracking,
        "Cloud-optimized content",
        "Windows can show cloud-optimized content such as suggested apps, tips and recommendations fetched from Microsoft. Turning this off writes DisableCloudOptimizedContent = 1.",
        HKLM, CLOUD, "DisableCloudOptimizedContent", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.consumer-account-content", POLICY_APP, S::System, C::Tracking,
        "Consumer account content and notifications",
        "Consumer-focused account content, such as Microsoft account promotions and suggestions, can be shown in Windows. Turning this off writes DisableConsumerAccountStateContent = 1.",
        HKLM, CLOUD, "DisableConsumerAccountStateContent", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.spotlight", POLICY_APP, S::System, C::Tracking,
        "Windows Spotlight",
        "Windows Spotlight fetches rotating lock screen pictures and promotional tips and suggestions from Microsoft. Turning this off writes DisableWindowsSpotlightFeatures = 1.",
        HKLM, CLOUD, "DisableWindowsSpotlightFeatures", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.soft-landing", POLICY_APP, S::System, C::Tracking,
        "Windows tips and soft landing pages",
        "Windows shows tips and soft landing pages that introduce features and Microsoft services after sign-in or updates. Turning this off writes DisableSoftLanding = 1.",
        HKLM, CLOUD, "DisableSoftLanding", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.ceip", POLICY_APP, S::System, C::Telemetry,
        "Customer Experience Improvement Program",
        "The older CEIP program. Microsoft turned it off for most consumer editions, but the policy can still be set by older images, tools or domain administrators.",
        HKLM, r"SOFTWARE\Policies\Microsoft\SQMClient\Windows", "CEIPEnable", DW, b("1", "0", Some(false), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.wer-disabled", POLICY_APP, S::System, C::Telemetry,
        "Windows Error Reporting",
        "Lets Windows Error Reporting collect crash and problem reports. On writes Disabled = 0, so reports are collected; Off writes Disabled = 1, so nothing is collected or sent. Collecting does not have to mean sending: keep this on and turn on \"Keep error reports on this PC\" to hold reports in the local queue instead of uploading them.",
        HKLM, WER, "Disabled", DW, b("0", "1", Some(true), Some(true)), "Group Policy (all users)"),
    wdx!("win.gpo.wer-queue", POLICY_APP, S::System, C::Telemetry,
        "Keep error reports on this PC",
        "Same as Group Policy \"Configure Report Queue\" with Always queue: On writes ForceQueue = 1 and DisableQueue = 0, so every report goes into %ProgramData%\\Microsoft\\Windows\\WER\\ReportQueue instead of being uploaded. Windows may remind you that reports are waiting, but nothing goes to Microsoft unless you choose to send them (for example from the Solutions to Problems page in Control Panel). Off writes ForceQueue = 0 and DisableQueue = 1, which turns queueing off.",
        HKLM, WER, "ForceQueue", DW, b("1", "0", Some(false), Some(true)), "Group Policy (all users)", WER_QUEUE_EXTRA),
    wd!("win.gpo.wer-no-extra", POLICY_APP, S::System, C::Telemetry,
        "Send extra error report data",
        "When a report is sent, Windows can also send more files and details beyond the basic report. Turning this off writes DontSendAdditionalData = 1, so only the basic report is sent. It matters most together with \"Keep error reports on this PC\", in case you send a queued report yourself.",
        HKLM, WER, "DontSendAdditionalData", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.wer-os-dumps-auto", POLICY_APP, S::System, C::Telemetry,
        "Automatically send OS memory dumps",
        "Lets Windows upload memory dumps for its own error reports automatically, without telling you. Windows treats this as on when the value is absent, so leaving the row alone still allows those uploads. Off writes AutoApproveOSDumps = 0, and memory dumps then follow the normal consent rules and the report queue. It does not cover error reports from other programs.",
        HKLM, WER, "AutoApproveOSDumps", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.appcompat-inventory", POLICY_APP, S::System, C::Telemetry,
        "Application inventory collector",
        "The Application Compatibility inventory collector keeps a list of the programs and drivers installed on this PC and sends it to Microsoft as part of compatibility telemetry. Windows has no documented setting that keeps the collector working while blocking that upload: turning this off writes DisableInventory = 1, which stops the collector and the data it sends, and compatibility advice can be less precise. Leaving it on writes DisableInventory = 0 and lets it run and send.",
        HKLM, APPCOMPAT, "DisableInventory", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.game-dvr", POLICY_APP, S::System, C::Sharing,
        "Game DVR and Game Bar capture",
        "The all-users policy that allows Game DVR recording and broadcasting. It is separate from the per-user Game DVR switch above. Turning this off writes AllowGameDVR = 0.",
        HKLM, GAMEDVR, "AllowGameDVR", DW, b("1", "0", Some(true), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.delivery-optimization", POLICY_APP, S::Network, C::Network,
        "Windows Update delivery optimization",
        "Chooses how Delivery Optimization downloads Windows updates. 1 is the Windows default and shares updates with PCs on the same network. 0 stops PC sharing but still gets download details from the Delivery Optimization cloud service. 99 stops PC sharing and does not contact the Delivery Optimization cloud service at all, fetching content over HTTP from Microsoft; it is meant for offline networks. Windows Update works in modes 0, 1 and 99. 100 (Bypass) is deprecated in Windows 11 and can make some updates fail to download (error 0x80d03002), so Microsoft recommends 0 to turn off PC sharing and 99 when there is no internet access.",
        HKLM, DO, "DODownloadMode", DW,
        ch(&[("0", "HTTP only: no PC sharing, Windows Update works", "0"), ("1", "Local network PCs: shares updates, Windows Update works", "1"), ("99", "Simple: no PC sharing, no Delivery Optimization cloud service, Windows Update works", "99"), ("100", "Bypass: deprecated, some Windows Update downloads can fail", "100")], Some("1"), Some("99")), "Group Policy (all users)"),
    wd!("win.gpo.remote-desktop", POLICY_APP, S::Network, C::Sharing,
        "Remote Desktop connections",
        "The fDenyTSConnections policy. Off writes fDenyTSConnections = 1 and refuses incoming Remote Desktop connections, which is the Windows default. Turning it on writes fDenyTSConnections = 0, which allows Remote Desktop to be enabled in Settings.",
        HKLM, r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fDenyTSConnections", DW, b("0", "1", Some(false), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.remote-assistance", POLICY_APP, S::Network, C::Sharing,
        "Remote Assistance invitations",
        "The fAllowToGetHelp policy. Turning it off stops this computer from receiving Remote Assistance invitations, which can give another person access to the desktop and files.",
        HKLM, r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fAllowToGetHelp", DW, b("1", "0", Some(false), Some(false)), "Group Policy (all users)"),
    wd!("win.gpo.defender-samples", POLICY_APP, S::System, C::Security,
        "Microsoft Defender sample submission",
        "Decides whether Defender uploads suspicious files to Microsoft. Never send (2) is the most private; Always prompt (0) and Send safe samples (1) share files, and Send all samples (3) shares any sample. Tamper Protection can block this change.",
        HKLM, r"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet", "SubmitSamplesConsent", DW,
        ch(&[("0", "Always prompt", "0"), ("1", "Send safe samples", "1"), ("2", "Never send", "2"), ("3", "Send all samples", "3")], Some("1"), Some("2")), "Group Policy (all users)"),
    wd!("win.gpo.app-camera", POLICY_APP, S::Permissions, C::Sharing,
        "Camera access for all apps (policy)",
        "The LetAppsAccessCamera policy. Force deny blocks every app for every user, Force allow permits them without user control, and Let each user decide leaves the switches in Settings active.",
        HKLM, APPPRIV, "LetAppsAccessCamera", DW, ch(APP_PRIVACY_OPTS, Some("user"), Some("deny")), "Group Policy (all users)"),
    wd!("win.gpo.app-microphone", POLICY_APP, S::Permissions, C::Sharing,
        "Microphone access for all apps (policy)",
        "The LetAppsAccessMicrophone policy, with the same choices as the camera policy. Force deny blocks every app for every user.",
        HKLM, APPPRIV, "LetAppsAccessMicrophone", DW, ch(APP_PRIVACY_OPTS, Some("user"), Some("deny")), "Group Policy (all users)"),
    wd!("win.gpo.app-location", POLICY_APP, S::Permissions, C::Location,
        "Location access for all apps (policy)",
        "The LetAppsAccessLocation policy, with the same choices as the camera policy. Force deny blocks location for every app and every user.",
        HKLM, APPPRIV, "LetAppsAccessLocation", DW, ch(APP_PRIVACY_OPTS, Some("user"), Some("deny")), "Group Policy (all users)"),
    wd!("win.gpo.app-contacts", POLICY_APP, S::Permissions, C::Sharing,
        "Contacts access for all apps (policy)",
        "The LetAppsAccessContacts policy. Force deny blocks contacts access for every app and every user.",
        HKLM, APPPRIV, "LetAppsAccessContacts", DW, ch(APP_PRIVACY_OPTS, Some("user"), None), "Group Policy (all users)"),
    wd!("win.gpo.app-calendar", POLICY_APP, S::Permissions, C::Sharing,
        "Calendar access for all apps (policy)",
        "The LetAppsAccessCalendar policy. Force deny blocks calendar access for every app and every user.",
        HKLM, APPPRIV, "LetAppsAccessCalendar", DW, ch(APP_PRIVACY_OPTS, Some("user"), None), "Group Policy (all users)"),

    // ---------------------------------------------------------------- Device-wide (HKLM)
    wd!("win.device.location", PERMISSIONS_APP, S::Permissions, C::Location,
        "Location service for all users",
        "The device-wide ConsentStore switch for location. Deny stops location for every account on this computer, on top of each account's own switch.",
        HKLM, DCS_LOCATION, "Value", SZ, b("Allow", "Deny", Some(true), Some(false)), "Device-wide permission switches (all users)"),
    wd!("win.device.camera", PERMISSIONS_APP, S::Permissions, C::Sharing,
        "Camera for all users",
        "The device-wide ConsentStore switch for the camera. Deny blocks camera access for every account on this computer.",
        HKLM, DCS_WEBCAM, "Value", SZ, b("Allow", "Deny", Some(true), Some(false)), "Device-wide permission switches (all users)"),
    wd!("win.device.microphone", PERMISSIONS_APP, S::Permissions, C::Sharing,
        "Microphone for all users",
        "The device-wide ConsentStore switch for the microphone. Deny blocks microphone access for every account on this computer.",
        HKLM, DCS_MICROPHONE, "Value", SZ, b("Allow", "Deny", Some(true), Some(false)), "Device-wide permission switches (all users)"),
    wd!("win.device.contacts", PERMISSIONS_APP, S::Permissions, C::Sharing,
        "Contacts for all users",
        "The device-wide ConsentStore switch for contacts. Deny blocks contacts access for every account on this computer.",
        HKLM, DCS_CONTACTS, "Value", SZ, b("Allow", "Deny", Some(true), None), "Device-wide permission switches (all users)"),
    wd!("win.device.calendar", PERMISSIONS_APP, S::Permissions, C::Sharing,
        "Calendar for all users",
        "The device-wide ConsentStore switch for the calendar. Deny blocks calendar access for every account on this computer.",
        HKLM, DCS_APPOINTMENTS, "Value", SZ, b("Allow", "Deny", Some(true), None), "Device-wide permission switches (all users)"),

    // ---------------------------------------------------------------- Services and features
    wd!("win.service.diagtrack", SERVICES_APP, S::System, C::Telemetry,
        "Connected User Experiences and Telemetry (DiagTrack)",
        "The DiagTrack service collects and uploads Windows diagnostic data, including usage, error and reliability events. Disabling it stops the service and keeps it from starting at boot.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", DW, b("3", "4", Some(true), Some(false)), "Services"),
    wd!("win.service.dmwappush", SERVICES_APP, S::System, C::Telemetry,
        "Device Management WAP Push (dmwappushservice)",
        "Handles WAP push messages for device management and is used by some telemetry and mobile device management scenarios. It is not needed on most home computers.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\dmwappushservice", "Start", DW, b("3", "4", Some(true), Some(false)), "Services"),
    wd!("win.service.mapsbroker", SERVICES_APP, S::System, C::Location,
        "Downloaded Maps Manager (MapsBroker)",
        "Downloads and updates offline maps in the background. If you never use the Maps app offline, stopping it saves background network activity.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\MapsBroker", "Start", DW, b("2", "4", Some(true), Some(false)), "Services"),
    wd!("win.service.remote-registry", SERVICES_APP, S::Network, C::Network,
        "Remote Registry",
        "Lets remote users read and change this computer's registry over the network. It is off by default on Windows 10 and 11; this row turns it off explicitly and stops it.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\RemoteRegistry", "Start", DW, b("3", "4", Some(false), Some(false)), "Services"),
    wd!("win.service.remote-access", SERVICES_APP, S::Network, C::Sharing,
        "Routing and Remote Access",
        "Accepts incoming VPN and dial-up connections to this computer. It is not needed on a normal client PC.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\RemoteAccess", "Start", DW, b("2", "4", Some(false), Some(false)), "Services"),
    wd!("win.service.wsearch", SERVICES_APP, S::System, C::History,
        "Windows Search indexing (WSearch)",
        "WSearch builds a local index of file names, contents, mail and Start menu items so search is fast. The index stays on this computer, but stopping the service disables indexed search in File Explorer, Outlook and Start.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\WSearch", "Start", DW, b("2", "4", Some(true), None), "Services"),
    wd!("win.security.smb1", SERVICES_APP, S::Network, C::Security,
        "SMB version 1 file sharing",
        "SMBv1 is the old file-sharing protocol with serious security holes (for example EternalBlue). Windows 11 disables it by default. Off sets the server-side SMB1 value to 0; a reboot is needed for the change to take full effect.",
        HKLM, LANMAN, "SMB1", DW, b("1", "0", Some(false), Some(false)), "Network protocols"),
    wd!("win.security.remote-assistance", SERVICES_APP, S::Network, C::Sharing,
        "Remote Assistance (fAllowToGetHelp)",
        "The non-policy Remote Assistance switch under Terminal Services. Off stops this computer from accepting help invitations. The Group Policy row above sets the policy version; both may exist on the same machine.",
        HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fAllowToGetHelp", DW, b("1", "0", Some(false), Some(false)), "Network protocols"),
    wd!("win.security.rdp", SERVICES_APP, S::Network, C::Sharing,
        "Remote Desktop (fDenyTSConnections)",
        "The direct Terminal Server switch. On means connections are denied. This is the same state the Settings Remote Desktop toggle changes, without the policy layer.",
        HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", DW, b("1", "0", Some(true), Some(true)), "Network protocols"),
    wd!("win.service.bluetooth", SERVICES_APP, S::Network, C::Sharing,
        "Bluetooth Support Service (bthserv)",
        "Lets Windows use Bluetooth devices such as headphones, mice and phones. While it is on, the computer can be visible to nearby devices when you pair. Turning it off stops the service and keeps it from starting at boot; Bluetooth devices then stop working.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\bthserv", "Start", DW, b("3", "4", Some(true), None), "Services"),
    wd!("win.service.sshd", SERVICES_APP, S::Network, C::Sharing,
        "OpenSSH SSH Server (sshd)",
        "SSH (Secure Shell) is a way to log in to a computer over the network and control it from another one. The sshd service is the part that accepts those logins. It is an optional Windows feature and is not installed by default; if it is present, turning this off stops it and keeps it from starting at boot.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\sshd", "Start", DW, b("3", "4", Some(false), None), "Services"),
    wd!("win.service.mobile-broadband", SERVICES_APP, S::Network, C::Network,
        "Mobile broadband service (WwanSvc)",
        "Manages mobile broadband modems (3G, 4G, 5G) and some USB phones. If you never connect through a mobile network, turning it off saves a background service; mobile broadband then stops working.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\WwanSvc", "Start", DW, b("3", "4", Some(true), None), "Services"),
    wd!("win.service.location", SERVICES_APP, S::System, C::Location,
        "Geolocation Service (lfsvc)",
        "Works out the computer's position for Windows location and for apps that ask for it. Turning it off stops the service and keeps it from starting at boot; location-based features then stop working.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\lfsvc", "Start", DW, b("3", "4", Some(true), Some(false)), "Services"),
    wd!("win.service.network-publication", SERVICES_APP, S::Network, C::Network,
        "Network discovery publication (FDResPub)",
        "Function Discovery Resource Publication announces this computer and its shared folders to other devices on the local network, so they can find it in Network. Turning it off hides the computer from that list; network discovery in Settings may also show it as off.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\FDResPub", "Start", DW, b("3", "4", Some(true), Some(false)), "Services"),
    wd!("win.service.ssdp", SERVICES_APP, S::Network, C::Network,
        "SSDP Discovery (SSDPSRV)",
        "SSDP is the discovery part of UPnP. The service finds media servers and other UPnP devices on the local network and lets other devices find this computer. Turning it off stops that discovery; some apps and streaming devices may then not see each other.",
        HKLM, r"SYSTEM\CurrentControlSet\Services\SSDPSRV", "Start", DW, b("3", "4", Some(true), Some(false)), "Services"),
    wd!("win.gpo.connectivity-check", POLICY_APP, S::Network, C::Network,
        "Active network connectivity checks",
        "Windows regularly downloads a small file from Microsoft to test whether this computer has internet access. Turning this off writes NoActiveProbe = 1, which stops those probes; the network icon and some apps may then be slower to notice that a connection is back.",
        HKLM, NCSI, "NoActiveProbe", DW, b("0", "1", Some(true), Some(false)), "Group Policy (all users)"),

    // ---------------------------------------------------------------- Logs and crash dumps
    wd!("win.logs.crash-dump", LOGS_APP, S::System, C::Telemetry,
        "Memory dump saved when Windows crashes",
        "When Windows itself stops with a blue screen, it can write part of memory to C:\\Windows\\Minidump or C:\\Windows\\MEMORY.DMP and tell Microsoft about it. A complete dump holds whatever was in memory, including documents and passwords. None keeps no dump; Small keeps only the few details needed to find the faulty driver; Automatic lets Windows choose.",
        HKLM, CRASH, "CrashDumpEnabled", DW,
        ch(&[("0", "None", "0"), ("1", "Complete memory dump", "1"), ("2", "Kernel memory dump", "2"), ("3", "Small memory dump (minidump)", "3"), ("7", "Automatic (Windows chooses)", "7")], Some("7"), Some("0")), "Crash dumps"),

    // ---------------------------------------------------------------- Browser policies (HKLM)
    wd!("win.bpolicy.firefox.policies.DisableTelemetry", "firefox", S::Browsers, C::Telemetry,
        "Turn off telemetry",
        "Sets DisableTelemetry to true for every Firefox profile. Firefox stops sending performance, hardware and usage data to Mozilla. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_POL, "DisableTelemetry", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.firefox.policies.DisableFirefoxStudies", "firefox", S::Browsers, C::Telemetry,
        "Turn off studies",
        "Sets DisableFirefoxStudies to true for every Firefox profile. Mozilla can no longer turn experimental features on or off for this browser. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_POL, "DisableFirefoxStudies", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.firefox.policies.DisablePocket", "firefox", S::Browsers, C::Tracking,
        "Turn off Pocket",
        "Sets DisablePocket to true for every Firefox profile. The Pocket save-for-later button and its recommended stories are removed. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_POL, "DisablePocket", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.firefox.policies.NetworkPrediction", "firefox", S::Browsers, C::Network,
        "Turn off DNS prefetching and preconnecting",
        "Sets NetworkPrediction to false for every Firefox profile. Firefox stops looking up the addresses of links on a page, and stops opening connections to sites, before you click. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_POL, "NetworkPrediction", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.firefox.policies.CaptivePortal", "firefox", S::Browsers, C::Network,
        "Turn off captive portal detection",
        "Sets CaptivePortal to false for every Firefox profile. Firefox stops contacting a Mozilla server to find hotel and airport Wi-Fi login pages. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_POL, "CaptivePortal", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.firefox.FirefoxSuggest.SponsoredSuggestions", "firefox", S::Browsers, C::Tracking,
        "Turn off sponsored suggestions",
        "Sets FirefoxSuggest\\SponsoredSuggestions to false for every Firefox profile. Paid results no longer appear in the address bar as you type. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_SUGGEST, "SponsoredSuggestions", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.firefox.FirefoxSuggest.ImproveSuggest", "firefox", S::Browsers, C::Tracking,
        "Turn off sending address bar searches to Mozilla",
        "Sets FirefoxSuggest\\ImproveSuggest to false for every Firefox profile. What you type in the address bar is no longer sent to Mozilla to improve its suggestions. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_SUGGEST, "ImproveSuggest", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.firefox.EnableTrackingProtection.Value", "firefox", S::Browsers, C::Tracking,
        "Enforce tracking protection in all windows",
        "Sets EnableTrackingProtection\\Value to true for every Firefox profile. Known trackers are blocked in normal windows too, not only in private windows. Turning the switch off removes the policy and Firefox's own setting applies again.",
        HKLM, FX_ETP, "Value", DW, pol("1"), "Policies for all users"),

    wd!("win.bpolicy.brave.MetricsReportingEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off usage statistics and crash reports",
        "Sets MetricsReportingEnabled to 0 for every profile. The browser stops sending usage and crash data to its maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "MetricsReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.UrlKeyedAnonymizedDataCollectionEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off sending page addresses to improve suggestions",
        "Sets UrlKeyedAnonymizedDataCollectionEnabled to 0 for every profile. \"Make searches and browsing better\" stops sending the addresses of pages you visit to the browser maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "UrlKeyedAnonymizedDataCollectionEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.SafeBrowsingExtendedReportingEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off Safe Browsing extended reporting",
        "Sets SafeBrowsingExtendedReportingEnabled to 0 for every profile. Local checks against lists of dangerous sites keep working; samples of pages and downloads are no longer uploaded. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "SafeBrowsingExtendedReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.AlternateErrorPagesEnabled", "brave", S::Browsers, C::Tracking,
        "Turn off suggestions for pages that cannot be found",
        "Sets AlternateErrorPagesEnabled to 0 for every profile. The browser stops asking a web service for similar addresses when a page fails to load. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "AlternateErrorPagesEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.SpellCheckServiceEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off online spell check",
        "Sets SpellCheckServiceEnabled to 0 for every profile. Text typed in web forms stays on the computer for spell checking. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "SpellCheckServiceEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.SearchSuggestEnabled", "brave", S::Browsers, C::Tracking,
        "Turn off search suggestions",
        "Sets SearchSuggestEnabled to 0 for every profile. What you type in the address bar is no longer sent to the search engine as you type. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "SearchSuggestEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.NetworkPredictionOptions", "brave", S::Browsers, C::Network,
        "Turn off page preloading",
        "Sets NetworkPredictionOptions to 2 (never preload) for every profile. The browser stops connecting to and loading pages before you click them. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "NetworkPredictionOptions", DW, pol("2"), "Policies for all users"),
    wd!("win.bpolicy.brave.WebRtcIPHandling", "brave", S::Browsers, C::Network,
        "Limit WebRTC to your public IP address",
        "Sets WebRtcIPHandling to default_public_interface_only for every profile. Video calls keep working, but websites no longer see your local network addresses. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "WebRtcIPHandling", SZ, pol("default_public_interface_only"), "Policies for all users"),
    wd!("win.bpolicy.brave.BlockThirdPartyCookies", "brave", S::Browsers, C::Tracking,
        "Block third-party cookies",
        "Sets BlockThirdPartyCookies to 1 for every profile. Cookies from other sites embedded in a page can no longer follow you across the web. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "BlockThirdPartyCookies", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.brave.BackgroundModeEnabled", "brave", S::Browsers, C::Network,
        "Turn off background mode",
        "Sets BackgroundModeEnabled to 0 for every profile. The browser closes when its last window closes instead of staying in the notification area. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "BackgroundModeEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.PrivacySandboxAdTopicsEnabled", "brave", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox topics",
        "Sets PrivacySandboxAdTopicsEnabled to 0 for every profile. The browser stops working out a list of topics that describe your browsing for advertisers. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "PrivacySandboxAdTopicsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.PrivacySandboxSiteEnabledAdsEnabled", "brave", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox site-suggested ads",
        "Sets PrivacySandboxSiteEnabledAdsEnabled to 0 for every profile. Sites can no longer ask the browser to show you ads based on other sites you visited. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "PrivacySandboxSiteEnabledAdsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.PrivacySandboxAdMeasurementEnabled", "brave", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox ad measurement",
        "Sets PrivacySandboxAdMeasurementEnabled to 0 for every profile. The browser stops keeping and reporting the private measurements that tell advertisers whether an ad worked. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, BRAVE_POL, "PrivacySandboxAdMeasurementEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.MetricsReportingEnabled", "google-chrome", S::Browsers, C::Telemetry,
        "Turn off usage statistics and crash reports",
        "Sets MetricsReportingEnabled to 0 for every profile. The browser stops sending usage and crash data to its maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "MetricsReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.UrlKeyedAnonymizedDataCollectionEnabled", "google-chrome", S::Browsers, C::Telemetry,
        "Turn off sending page addresses to improve suggestions",
        "Sets UrlKeyedAnonymizedDataCollectionEnabled to 0 for every profile. \"Make searches and browsing better\" stops sending the addresses of pages you visit to the browser maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "UrlKeyedAnonymizedDataCollectionEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.SafeBrowsingExtendedReportingEnabled", "google-chrome", S::Browsers, C::Telemetry,
        "Turn off Safe Browsing extended reporting",
        "Sets SafeBrowsingExtendedReportingEnabled to 0 for every profile. Local checks against lists of dangerous sites keep working; samples of pages and downloads are no longer uploaded. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "SafeBrowsingExtendedReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.AlternateErrorPagesEnabled", "google-chrome", S::Browsers, C::Tracking,
        "Turn off suggestions for pages that cannot be found",
        "Sets AlternateErrorPagesEnabled to 0 for every profile. The browser stops asking a web service for similar addresses when a page fails to load. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "AlternateErrorPagesEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.SpellCheckServiceEnabled", "google-chrome", S::Browsers, C::Telemetry,
        "Turn off online spell check",
        "Sets SpellCheckServiceEnabled to 0 for every profile. Text typed in web forms stays on the computer for spell checking. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "SpellCheckServiceEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.SearchSuggestEnabled", "google-chrome", S::Browsers, C::Tracking,
        "Turn off search suggestions",
        "Sets SearchSuggestEnabled to 0 for every profile. What you type in the address bar is no longer sent to the search engine as you type. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "SearchSuggestEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.NetworkPredictionOptions", "google-chrome", S::Browsers, C::Network,
        "Turn off page preloading",
        "Sets NetworkPredictionOptions to 2 (never preload) for every profile. The browser stops connecting to and loading pages before you click them. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "NetworkPredictionOptions", DW, pol("2"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.WebRtcIPHandling", "google-chrome", S::Browsers, C::Network,
        "Limit WebRTC to your public IP address",
        "Sets WebRtcIPHandling to default_public_interface_only for every profile. Video calls keep working, but websites no longer see your local network addresses. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "WebRtcIPHandling", SZ, pol("default_public_interface_only"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.BlockThirdPartyCookies", "google-chrome", S::Browsers, C::Tracking,
        "Block third-party cookies",
        "Sets BlockThirdPartyCookies to 1 for every profile. Cookies from other sites embedded in a page can no longer follow you across the web. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "BlockThirdPartyCookies", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.BackgroundModeEnabled", "google-chrome", S::Browsers, C::Network,
        "Turn off background mode",
        "Sets BackgroundModeEnabled to 0 for every profile. The browser closes when its last window closes instead of staying in the notification area. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "BackgroundModeEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.PrivacySandboxAdTopicsEnabled", "google-chrome", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox topics",
        "Sets PrivacySandboxAdTopicsEnabled to 0 for every profile. The browser stops working out a list of topics that describe your browsing for advertisers. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "PrivacySandboxAdTopicsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.PrivacySandboxSiteEnabledAdsEnabled", "google-chrome", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox site-suggested ads",
        "Sets PrivacySandboxSiteEnabledAdsEnabled to 0 for every profile. Sites can no longer ask the browser to show you ads based on other sites you visited. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "PrivacySandboxSiteEnabledAdsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.google-chrome.PrivacySandboxAdMeasurementEnabled", "google-chrome", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox ad measurement",
        "Sets PrivacySandboxAdMeasurementEnabled to 0 for every profile. The browser stops keeping and reporting the private measurements that tell advertisers whether an ad worked. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROME_POL, "PrivacySandboxAdMeasurementEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.MetricsReportingEnabled", "chromium", S::Browsers, C::Telemetry,
        "Turn off usage statistics and crash reports",
        "Sets MetricsReportingEnabled to 0 for every profile. The browser stops sending usage and crash data to its maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "MetricsReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.UrlKeyedAnonymizedDataCollectionEnabled", "chromium", S::Browsers, C::Telemetry,
        "Turn off sending page addresses to improve suggestions",
        "Sets UrlKeyedAnonymizedDataCollectionEnabled to 0 for every profile. \"Make searches and browsing better\" stops sending the addresses of pages you visit to the browser maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "UrlKeyedAnonymizedDataCollectionEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.SafeBrowsingExtendedReportingEnabled", "chromium", S::Browsers, C::Telemetry,
        "Turn off Safe Browsing extended reporting",
        "Sets SafeBrowsingExtendedReportingEnabled to 0 for every profile. Local checks against lists of dangerous sites keep working; samples of pages and downloads are no longer uploaded. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "SafeBrowsingExtendedReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.AlternateErrorPagesEnabled", "chromium", S::Browsers, C::Tracking,
        "Turn off suggestions for pages that cannot be found",
        "Sets AlternateErrorPagesEnabled to 0 for every profile. The browser stops asking a web service for similar addresses when a page fails to load. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "AlternateErrorPagesEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.SpellCheckServiceEnabled", "chromium", S::Browsers, C::Telemetry,
        "Turn off online spell check",
        "Sets SpellCheckServiceEnabled to 0 for every profile. Text typed in web forms stays on the computer for spell checking. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "SpellCheckServiceEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.SearchSuggestEnabled", "chromium", S::Browsers, C::Tracking,
        "Turn off search suggestions",
        "Sets SearchSuggestEnabled to 0 for every profile. What you type in the address bar is no longer sent to the search engine as you type. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "SearchSuggestEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.NetworkPredictionOptions", "chromium", S::Browsers, C::Network,
        "Turn off page preloading",
        "Sets NetworkPredictionOptions to 2 (never preload) for every profile. The browser stops connecting to and loading pages before you click them. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "NetworkPredictionOptions", DW, pol("2"), "Policies for all users"),
    wd!("win.bpolicy.chromium.WebRtcIPHandling", "chromium", S::Browsers, C::Network,
        "Limit WebRTC to your public IP address",
        "Sets WebRtcIPHandling to default_public_interface_only for every profile. Video calls keep working, but websites no longer see your local network addresses. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "WebRtcIPHandling", SZ, pol("default_public_interface_only"), "Policies for all users"),
    wd!("win.bpolicy.chromium.BlockThirdPartyCookies", "chromium", S::Browsers, C::Tracking,
        "Block third-party cookies",
        "Sets BlockThirdPartyCookies to 1 for every profile. Cookies from other sites embedded in a page can no longer follow you across the web. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "BlockThirdPartyCookies", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.chromium.BackgroundModeEnabled", "chromium", S::Browsers, C::Network,
        "Turn off background mode",
        "Sets BackgroundModeEnabled to 0 for every profile. The browser closes when its last window closes instead of staying in the notification area. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "BackgroundModeEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.PrivacySandboxAdTopicsEnabled", "chromium", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox topics",
        "Sets PrivacySandboxAdTopicsEnabled to 0 for every profile. The browser stops working out a list of topics that describe your browsing for advertisers. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "PrivacySandboxAdTopicsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.PrivacySandboxSiteEnabledAdsEnabled", "chromium", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox site-suggested ads",
        "Sets PrivacySandboxSiteEnabledAdsEnabled to 0 for every profile. Sites can no longer ask the browser to show you ads based on other sites you visited. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "PrivacySandboxSiteEnabledAdsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.chromium.PrivacySandboxAdMeasurementEnabled", "chromium", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox ad measurement",
        "Sets PrivacySandboxAdMeasurementEnabled to 0 for every profile. The browser stops keeping and reporting the private measurements that tell advertisers whether an ad worked. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, CHROMIUM_POL, "PrivacySandboxAdMeasurementEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.MetricsReportingEnabled", "microsoft-edge", S::Browsers, C::Telemetry,
        "Turn off usage statistics and crash reports",
        "Sets MetricsReportingEnabled to 0 for every profile. The browser stops sending usage and crash data to its maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "MetricsReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.UrlKeyedAnonymizedDataCollectionEnabled", "microsoft-edge", S::Browsers, C::Telemetry,
        "Turn off sending page addresses to improve suggestions",
        "Sets UrlKeyedAnonymizedDataCollectionEnabled to 0 for every profile. \"Make searches and browsing better\" stops sending the addresses of pages you visit to the browser maker. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "UrlKeyedAnonymizedDataCollectionEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.SafeBrowsingExtendedReportingEnabled", "microsoft-edge", S::Browsers, C::Telemetry,
        "Turn off Safe Browsing extended reporting",
        "Sets SafeBrowsingExtendedReportingEnabled to 0 for every profile. Local checks against lists of dangerous sites keep working; samples of pages and downloads are no longer uploaded. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "SafeBrowsingExtendedReportingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.AlternateErrorPagesEnabled", "microsoft-edge", S::Browsers, C::Tracking,
        "Turn off suggestions for pages that cannot be found",
        "Sets AlternateErrorPagesEnabled to 0 for every profile. The browser stops asking a web service for similar addresses when a page fails to load. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "AlternateErrorPagesEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.SpellCheckServiceEnabled", "microsoft-edge", S::Browsers, C::Telemetry,
        "Turn off online spell check",
        "Sets SpellCheckServiceEnabled to 0 for every profile. Text typed in web forms stays on the computer for spell checking. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "SpellCheckServiceEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.SearchSuggestEnabled", "microsoft-edge", S::Browsers, C::Tracking,
        "Turn off search suggestions",
        "Sets SearchSuggestEnabled to 0 for every profile. What you type in the address bar is no longer sent to the search engine as you type. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "SearchSuggestEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.NetworkPredictionOptions", "microsoft-edge", S::Browsers, C::Network,
        "Turn off page preloading",
        "Sets NetworkPredictionOptions to 2 (never preload) for every profile. The browser stops connecting to and loading pages before you click them. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "NetworkPredictionOptions", DW, pol("2"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.WebRtcIPHandling", "microsoft-edge", S::Browsers, C::Network,
        "Limit WebRTC to your public IP address",
        "Sets WebRtcIPHandling to default_public_interface_only for every profile. Video calls keep working, but websites no longer see your local network addresses. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "WebRtcIPHandling", SZ, pol("default_public_interface_only"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.BlockThirdPartyCookies", "microsoft-edge", S::Browsers, C::Tracking,
        "Block third-party cookies",
        "Sets BlockThirdPartyCookies to 1 for every profile. Cookies from other sites embedded in a page can no longer follow you across the web. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "BlockThirdPartyCookies", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.BackgroundModeEnabled", "microsoft-edge", S::Browsers, C::Network,
        "Turn off background mode",
        "Sets BackgroundModeEnabled to 0 for every profile. The browser closes when its last window closes instead of staying in the notification area. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "BackgroundModeEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.PrivacySandboxAdTopicsEnabled", "microsoft-edge", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox topics",
        "Sets PrivacySandboxAdTopicsEnabled to 0 for every profile. The browser stops working out a list of topics that describe your browsing for advertisers. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "PrivacySandboxAdTopicsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.PrivacySandboxSiteEnabledAdsEnabled", "microsoft-edge", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox site-suggested ads",
        "Sets PrivacySandboxSiteEnabledAdsEnabled to 0 for every profile. Sites can no longer ask the browser to show you ads based on other sites you visited. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "PrivacySandboxSiteEnabledAdsEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.microsoft-edge.PrivacySandboxAdMeasurementEnabled", "microsoft-edge", S::Browsers, C::Tracking,
        "Turn off Privacy Sandbox ad measurement",
        "Sets PrivacySandboxAdMeasurementEnabled to 0 for every profile. The browser stops keeping and reporting the private measurements that tell advertisers whether an ad worked. Turning the switch off removes the policy and the browser's own setting applies again.",
        HKLM, EDGE_POL, "PrivacySandboxAdMeasurementEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveP3AEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off Privacy-Preserving Product Analytics (P3A)",
        "Sets BraveP3AEnabled to 0 for every Brave profile. Brave stops sending anonymous answers about how the browser is used. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveP3AEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveStatsPingEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off the daily usage ping",
        "Sets BraveStatsPingEnabled to 0 for every Brave profile. Brave stops sending its daily active-user ping. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveStatsPingEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveWebDiscoveryEnabled", "brave", S::Browsers, C::Tracking,
        "Turn off the Web Discovery Project",
        "Sets BraveWebDiscoveryEnabled to 0 for every Brave profile. Brave stops sending information about pages you visit to Brave Search. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveWebDiscoveryEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveRewardsDisabled", "brave", S::Browsers, C::Tracking,
        "Turn off Brave Rewards",
        "Sets BraveRewardsDisabled to 1 for every Brave profile. Brave Rewards and its private ads are turned off. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveRewardsDisabled", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveWalletDisabled", "brave", S::Browsers, C::Security,
        "Turn off Brave Wallet",
        "Sets BraveWalletDisabled to 1 for every Brave profile. The built-in cryptocurrency wallet is turned off. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveWalletDisabled", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveVPNDisabled", "brave", S::Browsers, C::Network,
        "Turn off Brave VPN",
        "Sets BraveVPNDisabled to 1 for every Brave profile. The paid Brave VPN offered inside the browser is turned off. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveVPNDisabled", DW, pol("1"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveAIChatEnabled", "brave", S::Browsers, C::Telemetry,
        "Turn off Brave Leo AI chat",
        "Sets BraveAIChatEnabled to 0 for every Brave profile. The Leo assistant can no longer be used to answer questions or summarise pages. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveAIChatEnabled", DW, pol("0"), "Policies for all users"),
    wd!("win.bpolicy.brave.BraveNewsDisabled", "brave", S::Browsers, C::Tracking,
        "Turn off Brave News",
        "Sets BraveNewsDisabled to 1 for every Brave profile. The news feed on the new tab page is turned off. Turning the switch off removes the policy and Brave's own setting applies again.",
        HKLM, BRAVE_POL, "BraveNewsDisabled", DW, pol("1"), "Policies for all users"),
];

/// Definitions stored in the current user's hive.
pub fn user_defs() -> Vec<&'static WinDef> {
    DEFS.iter().filter(|d| d.hive == RegHive::CurrentUser).collect()
}

/// Definitions for the elevated helper. Each one has a fixed local-machine target.
/// Companion values get their own hidden definitions (ids ending in `.extra.<value>`)
/// so the helper accepts their targets and raw values; they are not rows of their own.
pub fn admin_defs() -> Vec<AdminDef> {
    let mut out = Vec::new();
    for d in DEFS.iter().filter(|d| d.hive == RegHive::LocalMachine) {
        let (kind, map, default, recommended) = model_parts(d);
        out.push(AdminDef {
            id: d.id.to_string(),
            app: d.app,
            title: d.title.to_string(),
            explanation: d.explanation.to_string(),
            category: d.category,
            section: d.section,
            kind,
            target: AdminTarget::Registry(registry_target(d)),
            map,
            default,
            recommended,
            companions: vec![],
            condition: Condition::Always,
        });
        for x in d.extra {
            out.push(AdminDef {
                id: format!("{}.extra.{}", d.id, x.value),
                app: d.app,
                title: d.title.to_string(),
                explanation: d.explanation.to_string(),
                category: d.category,
                section: d.section,
                kind: Kind::Bool,
                target: AdminTarget::Registry(extra_target(d, x)),
                map: ValueMap::bool(x.on, x.off),
                default: None,
                recommended: None,
                companions: vec![],
                condition: Condition::Always,
            });
        }
    }
    out
}

fn extra_target(d: &WinDef, x: &ExtraVal) -> RegistryTarget {
    RegistryTarget {
        hive: d.hive,
        path: d.key.to_string(),
        value: x.value.to_string(),
        kind: RegKind::Dword,
    }
}

/// The companion targets and maps for a row, in the same On/Off state as its main value.
pub fn companions(d: &WinDef) -> Vec<Companion> {
    d.extra
        .iter()
        .map(|x| Companion {
            target: Target::Admin(AdminTarget::Registry(extra_target(d, x))),
            map: ValueMap::bool(x.on, x.off),
        })
        .collect()
}

pub fn registry_target(d: &WinDef) -> RegistryTarget {
    RegistryTarget {
        hive: d.hive,
        path: d.key.to_string(),
        value: d.value.to_string(),
        kind: d.kind,
    }
}

pub fn model_parts(d: &WinDef) -> (Kind, ValueMap, Option<Value>, Option<Value>) {
    match &d.map {
        Map::Bool { on, off, default, rec } => (
            Kind::Bool,
            ValueMap::bool(on, off),
            default.map(Value::Bool),
            rec.map(Value::Bool),
        ),
        Map::Choice { opts, default, rec } => (
            Kind::Choice(
                opts.iter()
                    .map(|(id, label, _)| ChoiceOpt { id: id.to_string(), label: label.to_string() })
                    .collect(),
            ),
            ValueMap {
                entries: opts
                    .iter()
                    .map(|(id, _, raw)| (Value::Choice(id.to_string()), Some(raw.to_string())))
                    .collect(),
                aliases: vec![],
            },
            default.map(|v| Value::Choice(v.to_string())),
            rec.map(|v| Value::Choice(v.to_string())),
        ),
        Map::Policy { on } => (Kind::Bool, ValueMap::bool_or_absent(on), None, None),
    }
}

/// One app permission row found under ConsentStore. The registry path is part of the
/// row; ids use a stable hash so they cannot collide or contain registry separators.
#[derive(Clone, Debug)]
pub struct AppPermission {
    pub id: String,
    pub title: String,
    pub capability: &'static str,
    pub capability_title: &'static str,
    pub category: C,
    pub path: String,
    pub packaged: bool,
}

/// Enumerate per-app ConsentStore entries for the capabilities Windows records there:
/// camera, microphone, location, contacts, calendar, email, phone calls and notification
/// access. This is read-only and never creates keys. Only a live Windows run reads the
/// registry; fake test environments and other systems get no rows.
pub fn app_permissions(env: &Env) -> Vec<AppPermission> {
    if !env.is_windows() || !env.live {
        return vec![];
    }
    let caps: [(&str, &str, C); 8] = [
        ("webcam", "Camera", C::Sharing),
        ("microphone", "Microphone", C::Sharing),
        ("location", "Location", C::Location),
        ("contacts", "Contacts", C::Sharing),
        ("appointments", "Calendar", C::Sharing),
        ("email", "Email", C::Sharing),
        ("phoneCall", "Phone calls", C::Sharing),
        ("userNotificationListener", "Notification access", C::Sharing),
    ];
    let mut out = Vec::new();
    for (cap, title, cat) in caps {
        let base = format!(r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{cap}");
        let Ok(children) = crate::backends::registry::list_subkeys(&base) else { continue };
        let mut names: Vec<(String, bool)> = Vec::new();
        for child in children {
            if child.eq_ignore_ascii_case("NonPackaged") {
                let nested = format!(r"{base}\NonPackaged");
                if let Ok(apps) = crate::backends::registry::list_subkeys(&nested) {
                    for app in apps {
                        names.push((format!(r"{nested}\{app}"), false));
                    }
                }
            } else if !child.eq_ignore_ascii_case("Value") {
                names.push((format!(r"{base}\{child}"), true));
            }
        }
        names.sort();
        for (path, packaged) in names {
            let tail = path.rsplit('\\').next().unwrap_or("app");
            let hash = fnv1a(path.to_lowercase().as_bytes());
            let display = if packaged {
                tail.to_string()
            } else {
                friendly_app_path(tail)
            };
            out.push(AppPermission {
                id: format!("win.permission.{cap}.{hash:016x}"),
                title: format!("{title}: {display}"),
                capability: cap,
                capability_title: title,
                category: cat,
                path: path.clone(),
                packaged,
            });
        }
    }
    out
}

pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Desktop app permission paths look like `C:#Program Files#App#app.exe`. Windows uses
/// `#` in place of `\` there, so show the real path.
fn friendly_app_path(raw: &str) -> String {
    raw.replace('#', "\\")
}

/// The request files for the elevated helper live in a folder only this user can write
/// inside, under LOCALAPPDATA. The elevated process checks that any request it is asked
/// to run is directly inside this folder.
pub fn elevated_dir(env: &Env) -> std::path::PathBuf {
    env.cache.join("privacy-panel").join("elevated")
}

/// Return the canonical request path when `path` is a direct child of `elevated_dir`
/// with our request file name pattern. Anything else is refused.
pub fn checked_elevated_request(env: &Env, path: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let dir = elevated_dir(env)
        .canonicalize()
        .map_err(|e| format!("elevated request folder is not available: {e}"))?;
    let real = path
        .canonicalize()
        .map_err(|e| format!("elevated request file is not available: {e}"))?;
    if real.parent() != Some(dir.as_path()) {
        return Err("request file is not in the Privacy Panel elevated folder".into());
    }
    let name = real.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !name.starts_with("request-") || !name.ends_with(".json") {
        return Err("unexpected elevated request file name".into());
    }
    Ok(real)
}

pub fn response_path(request: &std::path::Path) -> std::path::PathBuf {
    let stem = request.file_stem().and_then(|s| s.to_str()).unwrap_or("request");
    request.with_file_name(format!("{stem}.response.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::{validate, AdminOp};

    fn long_dash(s: &str) -> bool {
        s.chars().any(|c| ('\u{2012}'..='\u{2015}').contains(&c))
    }

    #[test]
    fn catalogue_ids_are_unique_and_explained() {
        let mut ids = std::collections::HashSet::new();
        for d in DEFS {
            assert!(ids.insert(d.id), "duplicate id {}", d.id);
            assert!(!d.title.is_empty() && !d.explanation.is_empty(), "{}", d.id);
            assert!(!long_dash(d.title) && !long_dash(d.explanation), "{}", d.id);
            assert!(crate::about::setting(d.id).is_some(), "no \"What is this?\" text for {}", d.id);
            assert!(!d.key.starts_with("HKEY_") && !d.key.ends_with('\\'), "{}", d.id);
            assert!(!d.value.contains('\\'), "{}", d.id);
        }
        for app in [SETTINGS_APP, POLICY_APP, SERVICES_APP, PERMISSIONS_APP, LOGS_APP] {
            assert!(crate::about::app(app).is_some(), "no app text for {app}");
            assert!(DEFS.iter().any(|d| d.app == app), "{app} has no rows");
        }
    }

    #[test]
    fn browser_policy_rows_enforce_on_and_remove_on_off() {
        let mut count = 0;
        for d in DEFS.iter().filter(|d| d.id.starts_with("win.bpolicy.")) {
            count += 1;
            assert_eq!(d.hive, RegHive::LocalMachine, "{}", d.id);
            assert_eq!(d.section, S::Browsers, "{}", d.id);
            assert_eq!(d.group, "Policies for all users", "{}", d.id);
            let Map::Policy { on } = &d.map else { panic!("{} is not a policy map", d.id) };
            let (kind, map, default, rec) = model_parts(d);
            assert!(matches!(kind, Kind::Bool), "{}", d.id);
            assert_eq!(map.raw_for(&Value::Bool(true)), Some(Some(on.to_string())), "{} On raw", d.id);
            assert_eq!(map.raw_for(&Value::Bool(false)), Some(None), "{} Off must remove the value", d.id);
            assert_eq!(default, None, "{}", d.id);
            assert_eq!(rec, None, "{}", d.id);
        }
        assert_eq!(count, 8 + 4 * 13 + 8, "browser policy row count");
        for app in ["firefox", "brave", "google-chrome", "chromium", "microsoft-edge"] {
            assert!(DEFS.iter().any(|d| d.id.starts_with("win.bpolicy.") && d.app == app), "{app} has no policy rows");
            assert!(crate::about::app(app).is_some(), "no app text for {app}");
        }
    }

    /// Rows titled after a feature on a policy that disables it: Off is the
    /// recommended, private state, and Off writes the raw value that turns the
    /// feature off. On never turns a feature off and Off never turns one on.
    #[test]
    fn feature_policy_rows_recommend_off_and_write_the_disabling_value() {
        // (id, raw value that disables the feature)
        let rows = [
            ("win.gpo.consumer-features", "1"),
            ("win.gpo.cloud-content", "1"),
            ("win.gpo.consumer-account-content", "1"),
            ("win.gpo.spotlight", "1"),
            ("win.gpo.soft-landing", "1"),
            ("win.gpo.wer-no-extra", "1"),
            ("win.gpo.wer-os-dumps-auto", "0"),
            ("win.gpo.appcompat-inventory", "1"),
            ("win.gpo.game-dvr", "0"),
            ("win.gpo.remote-desktop", "1"),
        ];
        for (id, off_raw) in rows {
            let d = DEFS.iter().find(|d| d.id == id).unwrap_or_else(|| panic!("{id} is missing"));
            let (_, map, _, rec) = model_parts(d);
            assert_eq!(map.raw_for(&Value::Bool(false)), Some(Some(off_raw.to_string())), "{id}: Off raw");
            assert_eq!(rec, Some(Value::Bool(false)), "{id}: recommended is Off");
            let on_raw = map.raw_for(&Value::Bool(true)).flatten().expect("On raw");
            assert_ne!(on_raw, off_raw, "{id}: On and Off write the same value");
        }
    }

    #[test]
    fn default_and_recommended_values_exist_in_the_map() {
        for d in DEFS {
            let (_, map, default, rec) = model_parts(d);
            if let Some(v) = default {
                assert!(map.raw_for(&v).is_some(), "{} default {v:?}", d.id);
            }
            if let Some(v) = rec {
                assert!(map.raw_for(&v).is_some(), "{} recommended {v:?}", d.id);
            }
        }
    }

    #[test]
    fn admin_rows_are_whitelisted() {
        let defs = admin_defs();
        let main = DEFS.iter().filter(|d| d.hive == RegHive::LocalMachine).count();
        let extras: usize = DEFS.iter().filter(|d| d.hive == RegHive::LocalMachine).map(|d| d.extra.len()).sum();
        assert_eq!(defs.len(), main + extras, "every main row and every companion value has one definition");
        for d in &defs {
            match &d.target {
                AdminTarget::Registry(r) => assert_eq!(r.hive, RegHive::LocalMachine, "{}", d.id),
                other => panic!("{} is not a registry target: {other:?}", d.id),
            }
            for raw in d.map.raws() {
                let op = AdminOp { target: d.target.clone(), raw: raw.clone() };
                assert!(validate(&op, &defs).is_ok(), "{} refused {:?}", d.id, raw);
            }
            let bad = AdminOp { target: d.target.clone(), raw: Some("not-a-real-value".into()) };
            assert!(validate(&bad, &defs).is_err(), "{} accepted a bogus value", d.id);
            // Removing the value is allowed for whitelisted registry values only: that is
            // the "not configured" state undo writes when the value was absent before.
            let absent = AdminOp { target: d.target.clone(), raw: None };
            assert!(validate(&absent, &defs).is_ok(), "{} refused removal", d.id);
        }
        // Every companion a row can write is known to the helper with the same mapping,
        // and a value outside that mapping is still refused.
        for d in DEFS.iter().filter(|d| d.hive == RegHive::LocalMachine) {
            for c in companions(d) {
                let Target::Admin(a) = &c.target else { panic!("{}: companion is not an admin target", d.id) };
                assert!(defs.iter().any(|x| x.target == *a && x.map == c.map), "{}: companion {} is not whitelisted", d.id, a.describe());
                let bad = AdminOp { target: a.clone(), raw: Some("7".into()) };
                assert!(validate(&bad, &defs).is_err(), "{}: companion accepted a bogus value", d.id);
            }
        }
    }

    #[test]
    fn wer_queue_row_writes_both_policy_values() {
        let d = DEFS.iter().find(|d| d.id == "win.gpo.wer-queue").expect("win.gpo.wer-queue is missing");
        let (_, map, default, rec) = model_parts(d);
        assert_eq!(map.raw_for(&Value::Bool(true)), Some(Some("1".to_string())), "ForceQueue On");
        assert_eq!(map.raw_for(&Value::Bool(false)), Some(Some("0".to_string())), "ForceQueue Off");
        assert_eq!(default, Some(Value::Bool(false)), "queueing is not forced by default");
        assert_eq!(rec, Some(Value::Bool(true)), "keeping reports on this PC is recommended");

        let cs = companions(d);
        assert_eq!(cs.len(), 1);
        let c = &cs[0];
        let Target::Admin(a) = &c.target else { panic!("companion is not an admin target") };
        let AdminTarget::Registry(r) = a else { panic!("companion is not a registry value") };
        assert_eq!(r.hive, RegHive::LocalMachine);
        assert_eq!(r.path, WER);
        assert_eq!(r.value, "DisableQueue");
        assert_eq!(r.kind, RegKind::Dword);
        assert_eq!(c.map.raw_for(&Value::Bool(true)), Some(Some("0".to_string())), "DisableQueue On");
        assert_eq!(c.map.raw_for(&Value::Bool(false)), Some(Some("1".to_string())), "DisableQueue Off");

        // The helper accepts both companions and removing them again, through the hidden
        // definition named after the value.
        let defs = admin_defs();
        let hidden = defs
            .iter()
            .find(|x| x.target == *a)
            .unwrap_or_else(|| panic!("no helper definition for {}", a.describe()));
        assert_eq!(hidden.id, "win.gpo.wer-queue.extra.DisableQueue");
        for raw in [Some("0".to_string()), Some("1".to_string()), None] {
            let op = AdminOp { target: a.clone(), raw: raw.clone() };
            assert!(validate(&op, &defs).is_ok(), "helper refused {raw:?}");
        }
    }

    #[test]
    fn wer_rows_keep_reports_local_or_turn_them_off() {
        // Reporting itself stays recommended on so reports can be collected locally.
        let d = DEFS.iter().find(|d| d.id == "win.gpo.wer-disabled").unwrap();
        let (_, map, _, rec) = model_parts(d);
        assert_eq!(map.raw_for(&Value::Bool(true)), Some(Some("0".to_string())), "Disabled On: reporting allowed");
        assert_eq!(map.raw_for(&Value::Bool(false)), Some(Some("1".to_string())), "Disabled Off: reporting stopped");
        assert_eq!(rec, Some(Value::Bool(true)));
        // The local queue is the only row that recommends queueing reports.
        let queue = DEFS.iter().find(|d| d.id == "win.gpo.wer-queue").unwrap();
        let (_, _, _, rec) = model_parts(queue);
        assert_eq!(rec, Some(Value::Bool(true)));
        assert_eq!(queue.key, WER);
    }
}
