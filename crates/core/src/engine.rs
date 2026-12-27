//! Reading current values, applying changes, undo.

use crate::admin::{AdminOp, AdminRequest, AdminResponse, AdminTarget};
use crate::env::Env;
use crate::history::{self, Entry};
use crate::model::{ActionKind, Current, Kind, Model, Setting, Value, ValueMap};
use crate::target::{Snapshot, Target};

/// Runs root operations. The GUI uses pkexec; tests use a fake.
pub trait AdminExecutor {
    fn run(&self, req: &AdminRequest) -> Result<AdminResponse, String>;
}

/// Refuses everything (for contexts without a helper).
pub struct NoAdmin;
impl AdminExecutor for NoAdmin {
    fn run(&self, _req: &AdminRequest) -> Result<AdminResponse, String> {
        Err("Administrator changes are not available here.".into())
    }
}

/// The user-facing value a raw string stands for, if the map names it.
fn known_value(map: &ValueMap, normalize: impl Fn(&str) -> String, raw: &str) -> Option<Value> {
    let n = normalize(raw);
    for (v, er) in &map.entries {
        if let Some(er) = er {
            if normalize(er) == n {
                return Some(v.clone());
            }
        }
    }
    map.aliases.iter().find(|(a, _)| normalize(a) == n).map(|(_, v)| v.clone())
}

/// The registry value name a target names, for showing a mixed state in words.
fn raw_name(t: &Target) -> &str {
    match t {
        Target::Admin(AdminTarget::Registry(r)) | Target::Registry(r) => r.value.as_str(),
        _ => "value",
    }
}

pub fn read_current(env: &Env, s: &Setting) -> Current {
    match &s.kind {
        Kind::Info | Kind::Action(_) => return s.current.clone(),
        Kind::Bool | Kind::Choice(_) => {}
    }
    let spec = &s.spec;
    let raw = match spec.target.read_raw(env) {
        Ok(r) => r,
        Err(e) => return Current::Unavailable(format!("Could not read: {e}")),
    };
    let (value, is_default) = match &raw {
        Some(r) => match known_value(&spec.map, |x| spec.target.normalize(x), r) {
            Some(v) => (v, false),
            None => return Current::Other(r.clone()),
        },
        None => {
            if let Some((v, _)) = spec.map.entries.iter().find(|(_, r)| r.is_none()) {
                (v.clone(), true)
            } else {
                match &spec.default {
                    Some(v) => (v.clone(), true),
                    None => return Current::Unavailable("Not set".into()),
                }
            }
        }
    };
    // A companion value that is present must agree with the main value. If it does not
    // (for example ForceQueue = 1 with DisableQueue = 1), show the raw values instead
    // of claiming the setting is at the main value. An absent companion is simply not
    // configured and never contradicts the main value.
    let mut parts = vec![(
        raw_name(&spec.target).to_string(),
        raw.clone().unwrap_or_else(|| "not set".into()),
    )];
    let mut disagree = false;
    for c in &spec.companions {
        let cr = match c.target.read_raw(env) {
            Ok(r) => r,
            Err(e) => return Current::Unavailable(format!("Could not read: {e}")),
        };
        if let Some(r) = &cr {
            let cv = known_value(&c.map, |x| c.target.normalize(x), r);
            if cv.as_ref() != Some(&value) {
                disagree = true;
            }
            parts.push((raw_name(&c.target).to_string(), r.clone()));
        }
    }
    if disagree {
        return Current::Other(parts.iter().map(|(n, r)| format!("{n} = {r}")).collect::<Vec<_>>().join(", "));
    }
    Current::Value { value, is_default }
}

/// Refresh every setting's current value and running-app block.
pub fn refresh(env: &Env, model: &mut Model) {
    let running = crate::discovery::running_processes(env);
    let names: Vec<(String, String)> = model.apps.iter().map(|a| (a.id.clone(), a.name.clone())).collect();
    for s in &mut model.settings {
        s.current = read_current(env, s);
        s.blocked_by = if s.requires_closed.iter().any(|p| running.contains(p)) {
            names
                .iter()
                .find(|(id, _)| *id == s.app_id)
                .map(|(_, n)| n.clone())
                .or_else(|| Some(s.app_id.clone()))
        } else {
            None
        };
    }
}

#[derive(Clone, Debug)]
pub enum ChangeKind {
    Set(Option<String>),
    /// One raw value per target, for a setting with companion values.
    SetEach(Vec<Option<String>>),
    Restore(Snapshot),
}

#[derive(Clone, Debug)]
pub struct PlannedChange {
    pub setting_id: String,
    pub title: String,
    pub app_name: String,
    pub target: Target,
    pub kind: ChangeKind,
}

pub fn plan(model: &Model, s: &Setting, v: &Value) -> Result<PlannedChange, String> {
    if let Some(app) = &s.blocked_by {
        return Err(format!("Close {app} first."));
    }
    let unknown = || format!("\"{}\" cannot be set to {}", s.title, s.value_label(v));
    let raw = s.spec.map.raw_for(v).ok_or_else(|| unknown())?;
    let (target, kind) = if s.spec.companions.is_empty() {
        (s.spec.target.clone(), ChangeKind::Set(raw))
    } else {
        let mut targets = vec![s.spec.target.clone()];
        let mut raws = vec![raw];
        for c in &s.spec.companions {
            raws.push(c.map.raw_for(v).ok_or_else(|| unknown())?);
            targets.push(c.target.clone());
        }
        (Target::Multi(targets), ChangeKind::SetEach(raws))
    };
    Ok(PlannedChange {
        setting_id: s.id.clone(),
        title: s.title.clone(),
        app_name: model.app(&s.app_id).map(|a| a.name.clone()).unwrap_or_default(),
        target,
        kind,
    })
}

/// All changes that would bring settings to their recommended values.
pub fn plan_recommended<'a>(model: &Model, settings: impl Iterator<Item = &'a Setting>) -> Vec<PlannedChange> {
    settings
        .filter(|s| s.is_editable() && s.differs_from_recommended())
        .filter_map(|s| plan(model, s, s.recommended.as_ref()?).ok())
        .collect()
}

#[derive(Debug, Default)]
pub struct Report {
    pub applied: Vec<String>,
    pub errors: Vec<(String, String)>,
    pub batch: u64,
}

fn admin_targets(t: &Target) -> Vec<AdminTarget> {
    match t {
        Target::Admin(a) => vec![a.clone()],
        Target::Registry(r) if r.requires_admin() => vec![AdminTarget::Registry(r.clone())],
        Target::Multi(v) => v.iter().flat_map(admin_targets).collect(),
        _ => vec![],
    }
}

fn admin_ops(t: &Target, kind: &ChangeKind) -> Vec<AdminOp> {
    match (t, kind) {
        (Target::Multi(v), ChangeKind::SetEach(raws)) => v
            .iter()
            .zip(raws)
            .flat_map(|(t, raw)| admin_ops(t, &ChangeKind::Set(raw.clone())))
            .collect(),
        (_, ChangeKind::Set(raw)) => admin_targets(t)
            .into_iter()
            .map(|target| AdminOp { target, raw: raw.clone() })
            .collect(),
        (Target::Admin(a), ChangeKind::Restore(Snapshot::Raw(r))) => {
            vec![AdminOp { target: a.clone(), raw: r.clone() }]
        }
        (Target::Multi(v), ChangeKind::Restore(Snapshot::Multi(s))) => v
            .iter()
            .zip(s)
            .flat_map(|(t, s)| admin_ops(t, &ChangeKind::Restore(s.clone())))
            .collect(),
        _ => vec![],
    }
}

/// Write one raw value to each target of a `Multi`, in order. Used for user-level
/// settings with companions; if a later write fails, the caller restores the whole
/// `before` snapshot.
fn write_each(env: &Env, target: &Target, raws: &[Option<String>]) -> Result<(), String> {
    match target {
        Target::Multi(v) if v.len() == raws.len() => {
            for (t, raw) in v.iter().zip(raws) {
                t.write_raw(env, raw.as_deref())?;
            }
            Ok(())
        }
        _ => Err("the setting's targets and values do not match".into()),
    }
}

/// Apply changes as one batch. User-level changes are written directly; root changes are
/// sent to the helper in a single request (one password prompt).
pub fn apply(env: &Env, changes: &[PlannedChange], admin: &dyn AdminExecutor, undo_of: Option<u64>) -> Report {
    let batch = history::new_batch_id(env);
    let mut report = Report { batch, ..Default::default() };
    let mut entries = Vec::new();
    let time = history::now();

    for c in changes {
        for f in c.target.files() {
            history::backup_file(env, batch, &f);
        }
    }

    let mut admin_idx: Vec<(usize, std::ops::Range<usize>)> = Vec::new();
    let mut ops: Vec<AdminOp> = Vec::new();
    let mut befores: Vec<Option<Snapshot>> = Vec::new();

    for (i, c) in changes.iter().enumerate() {
        let before = match c.target.snapshot(env) {
            Ok(b) => b,
            Err(e) => {
                report.errors.push((c.title.clone(), e));
                befores.push(None);
                continue;
            }
        };
        befores.push(Some(before.clone()));
        if c.target.is_admin() {
            let o = admin_ops(&c.target, &c.kind);
            let start = ops.len();
            ops.extend(o);
            admin_idx.push((i, start..ops.len()));
            continue;
        }
        let res = match &c.kind {
            ChangeKind::Set(raw) => c.target.write_raw(env, raw.as_deref()),
            ChangeKind::SetEach(raws) => write_each(env, &c.target, raws),
            ChangeKind::Restore(snap) => c.target.restore(env, snap),
        };
        match res.and_then(|_| c.target.snapshot(env)) {
            Ok(after) => {
                report.applied.push(c.setting_id.clone());
                entries.push(Entry {
                    batch,
                    time,
                    setting_id: c.setting_id.clone(),
                    title: c.title.clone(),
                    app_name: c.app_name.clone(),
                    target: c.target.clone(),
                    before,
                    after,
                    undo_of,
                });
            }
            Err(e) => {
                // Put back anything half written (e.g. user.js done, prefs.js failed).
                if let Err(e2) = c.target.restore(env, &before) {
                    report.errors.push((c.title.clone(), format!("{e}; could not put the old value back: {e2}")));
                } else {
                    report.errors.push((c.title.clone(), e));
                }
            }
        }
    }

    if !ops.is_empty() {
        let req = AdminRequest { ops, dry_run: false };
        match admin.run(&req) {
            Ok(resp) => {
                for (i, range) in admin_idx {
                    let c = &changes[i];
                    let Some(results) = resp.results.get(range.clone()) else {
                        report.errors.push((c.title.clone(), "The helper gave no answer.".into()));
                        continue;
                    };
                    let failed: Vec<String> = results.iter().filter(|r| !r.ok).map(|r| r.message.clone()).collect();
                    if failed.is_empty() {
                        report.applied.push(c.setting_id.clone());
                        if let (Some(before), Ok(after)) = (befores[i].clone(), c.target.snapshot(env)) {
                            entries.push(Entry {
                                batch,
                                time,
                                setting_id: c.setting_id.clone(),
                                title: c.title.clone(),
                                app_name: c.app_name.clone(),
                                target: c.target.clone(),
                                before,
                                after,
                                undo_of,
                            });
                        }
                    } else {
                        report.errors.push((c.title.clone(), failed.join("; ")));
                    }
                }
            }
            Err(e) => {
                for (i, _) in admin_idx {
                    report.errors.push((changes[i].title.clone(), e.clone()));
                }
            }
        }
    }

    if let Err(e) = history::append(env, &entries) {
        report.errors.push(("History".into(), e));
    }
    report
}

/// Undo one batch by restoring each "before" state, in reverse order.
pub fn undo_batch(env: &Env, batch: u64, admin: &dyn AdminExecutor) -> Report {
    let b = history::batches(env).into_iter().find(|b| b.id == batch);
    let Some(b) = b else {
        return Report { errors: vec![("Undo".into(), "That change is no longer in the history.".into())], ..Default::default() };
    };
    let changes: Vec<PlannedChange> = b
        .entries
        .iter()
        .rev()
        .map(|e| PlannedChange {
            setting_id: e.setting_id.clone(),
            title: e.title.clone(),
            app_name: e.app_name.clone(),
            target: e.target.clone(),
            kind: ChangeKind::Restore(e.before.clone()),
        })
        .collect();
    apply(env, &changes, admin, Some(batch))
}

/// Put every setting this program ever changed back to how it was before the first change.
pub fn restore_everything(env: &Env, admin: &dyn AdminExecutor) -> Report {
    let changes: Vec<PlannedChange> = history::original_states(env)
        .into_iter()
        .map(|e| PlannedChange {
            setting_id: e.setting_id,
            title: e.title,
            app_name: e.app_name,
            target: e.target,
            kind: ChangeKind::Restore(e.before),
        })
        .collect();
    apply(env, &changes, admin, Some(0))
}

/// One-off actions. They cannot be undone.
pub fn run_action(env: &Env, kind: ActionKind) -> Result<String, String> {
    match kind {
        ActionKind::ClearThumbnails => {
            let dir = env.cache.join("thumbnails");
            let mut n = 0u64;
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for sub in rd.flatten() {
                    if let Ok(files) = std::fs::read_dir(sub.path()) {
                        for f in files.flatten() {
                            if f.path().is_file() && std::fs::remove_file(f.path()).is_ok() {
                                n += 1;
                            }
                        }
                    }
                }
            }
            Ok(format!("Removed {n} thumbnails."))
        }
        ActionKind::ClearRecentFiles => {
            let xbel = env.data.join("recently-used.xbel");
            if xbel.exists() {
                crate::target::write_file(
                    &xbel,
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xbel version=\"1.0\"\n      xmlns:bookmark=\"http://www.freedesktop.org/standards/desktop-bookmarks\"\n      xmlns:mime=\"http://www.freedesktop.org/standards/shared-mime-info\"\n>\n</xbel>\n",
                )?;
            }
            let mut n = 0;
            if let Ok(rd) = std::fs::read_dir(env.data.join("RecentDocuments")) {
                for f in rd.flatten() {
                    if std::fs::remove_file(f.path()).is_ok() {
                        n += 1;
                    }
                }
            }
            Ok(format!("Cleared the recent files list{}.", if n > 0 { format!(" and {n} KDE entries") } else { String::new() }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Companion, Section, Spec};
    use crate::target::{RegHive, RegKind, RegistryTarget};

    fn policy(value: &str) -> Target {
        Target::Admin(AdminTarget::Registry(RegistryTarget {
            hive: RegHive::LocalMachine,
            path: r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting".into(),
            value: value.into(),
            kind: RegKind::Dword,
        }))
    }

    /// A row shaped like the WER queue row: main value ForceQueue, companion DisableQueue.
    fn queue_setting() -> Setting {
        Setting {
            id: "win.gpo.wer-queue".into(),
            app_id: "windows-policy".into(),
            group: None,
            title: "Keep error reports on this PC".into(),
            explanation: String::new(),
            about: None,
            category: Category::Telemetry,
            section: Section::System,
            kind: Kind::Bool,
            recommended: Some(Value::Bool(true)),
            requires_closed: vec![],
            spec: Spec {
                target: policy("ForceQueue"),
                map: ValueMap::bool("1", "0"),
                default: Some(Value::Bool(false)),
                companions: vec![Companion { target: policy("DisableQueue"), map: ValueMap::bool("0", "1") }],
            },
            current: Current::Unavailable("Not read yet".into()),
            blocked_by: None,
        }
    }

    fn named_ops(ops: Vec<AdminOp>) -> Vec<(String, Option<String>)> {
        ops.into_iter()
            .map(|o| match o.target {
                AdminTarget::Registry(r) => (r.value, o.raw),
                AdminTarget::Ini { key, .. } => (key, o.raw),
                other => panic!("unexpected target {other:?}"),
            })
            .collect()
    }

    #[test]
    fn plan_with_companions_writes_each_value() {
        let model = Model::default();
        let s = queue_setting();

        // On is always queue: ForceQueue = 1 and DisableQueue = 0.
        let on = plan(&model, &s, &Value::Bool(true)).unwrap();
        assert!(matches!(on.target, Target::Multi(ref v) if v.len() == 2));
        assert_eq!(
            named_ops(admin_ops(&on.target, &on.kind)),
            vec![
                ("ForceQueue".to_string(), Some("1".to_string())),
                ("DisableQueue".to_string(), Some("0".to_string())),
            ]
        );

        // Off stops queueing: ForceQueue = 0 and DisableQueue = 1.
        let off = plan(&model, &s, &Value::Bool(false)).unwrap();
        assert_eq!(
            named_ops(admin_ops(&off.target, &off.kind)),
            vec![
                ("ForceQueue".to_string(), Some("0".to_string())),
                ("DisableQueue".to_string(), Some("1".to_string())),
            ]
        );

        // Undo sends one restore per target, in the same order, and absent values are kept
        // absent rather than turned into a number.
        let before = Snapshot::Multi(vec![Snapshot::Raw(None), Snapshot::Raw(Some("1".into()))]);
        assert_eq!(
            named_ops(admin_ops(&off.target, &ChangeKind::Restore(before))),
            vec![
                ("ForceQueue".to_string(), None),
                ("DisableQueue".to_string(), Some("1".to_string())),
            ]
        );
    }

    /// The WER queue row's shape with file targets, so `apply` can run against a
    /// fake environment without touching the real registry.
    fn companion_file_setting() -> Setting {
        fn file_policy(key: &str) -> Target {
            Target::Admin(AdminTarget::Ini {
                file: crate::admin::ManagedFile::Journald,
                group: "Journal".into(),
                key: key.into(),
            })
        }
        let mut s = queue_setting();
        s.id = "test.companions".into();
        s.spec.target = file_policy("ForceQueue");
        s.spec.companions = vec![Companion { target: file_policy("DisableQueue"), map: ValueMap::bool("0", "1") }];
        s
    }

    /// Records what would be sent to the helper and reports success without writing.
    struct FakeAdmin {
        seen: std::cell::RefCell<Vec<AdminOp>>,
    }

    impl AdminExecutor for FakeAdmin {
        fn run(&self, req: &AdminRequest) -> Result<AdminResponse, String> {
            self.seen.borrow_mut().extend(req.ops.iter().cloned());
            let results = req
                .ops
                .iter()
                .map(|_| crate::admin::OpResult { ok: true, message: "not written by the test".into() })
                .collect();
            Ok(AdminResponse { results })
        }
    }

    #[test]
    fn apply_sends_both_companion_values_to_the_helper() {
        let env = Env::for_test(
            &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/test-engine/apply-companions"),
        );
        let model = Model::default();
        let s = companion_file_setting();
        let change = plan(&model, &s, &Value::Bool(true)).unwrap();
        let fake = FakeAdmin { seen: std::cell::RefCell::new(Vec::new()) };
        let report = apply(&env, &[change], &fake, None);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.applied, vec!["test.companions".to_string()]);
        assert_eq!(
            named_ops(fake.seen.borrow().clone()),
            vec![
                ("ForceQueue".to_string(), Some("1".to_string())),
                ("DisableQueue".to_string(), Some("0".to_string())),
            ]
        );
    }

    #[test]
    fn known_value_reads_the_map_and_rejects_strangers() {
        let map = ValueMap::bool("1", "0");
        let norm = |x: &str| x.trim().to_string();
        assert_eq!(known_value(&map, norm, "1"), Some(Value::Bool(true)));
        assert_eq!(known_value(&map, norm, " 0 "), Some(Value::Bool(false)));
        assert_eq!(known_value(&map, norm, "2"), None);
        let companion = ValueMap::bool("0", "1");
        assert_eq!(known_value(&companion, norm, "0"), Some(Value::Bool(true)));
        assert_eq!(known_value(&companion, norm, "1"), Some(Value::Bool(false)));
    }

    #[test]
    fn write_each_needs_one_value_per_target() {
        let env = Env::for_test(
            &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/test-engine/write-each"),
        );
        let two = Target::Multi(vec![Target::None, Target::None]);
        assert!(write_each(&env, &two, &[None, None]).is_ok());
        assert!(write_each(&env, &two, &[None]).is_err());
        assert!(write_each(&env, &Target::None, &[None]).is_err());
    }
}
