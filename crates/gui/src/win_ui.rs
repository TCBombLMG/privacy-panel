//! Windows UI: a native egui/eframe window over the same core model the GTK app
//! uses. It shows Windows Settings switches, Group Policy rows (through UAC), services
//! and per-app permission switches, lets each be changed, and keeps the same undo
//! history as the Linux app.

use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::Duration;

use eframe::egui;
use privacy_core::engine::{self, PlannedChange, Report};
use privacy_core::history;
use privacy_core::model::{Category, Kind, Model, Scope, Section, Setting, Value};
use privacy_core::providers::collect_all;
use privacy_core::Env;

use crate::win_elevate::UacHelper;

pub fn run(env: Env) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 780.0])
            .with_min_inner_size([760.0, 520.0])
            .with_title("Privacy Panel"),
        ..Default::default()
    };
    let _ = eframe::run_native(
        "Privacy Panel",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(WinApp::new(env)))
        }),
    );
}

#[derive(Clone, Debug, PartialEq)]
enum View {
    Overview,
    Section(Section),
    Category(Category),
    App(String),
    History,
}

#[derive(Clone, Debug)]
enum ScopeFilter {
    All,
    Section(Section),
    Category(Category),
    App(String),
    Search(String),
}

enum Action {
    Open(View),
    Change(String, Value),
    Recommend(ScopeFilter),
    AboutSetting(String),
    ClearToast,
    Undo(u64),
    AskRestore,
    Reload,
}

struct Toast {
    msg: String,
    undo: Option<u64>,
}

struct Done {
    report: Report,
    note: Option<String>,
    model: Model,
}

struct WinApp {
    env: Env,
    model: Option<Model>,
    view: View,
    search: String,
    busy: Option<String>,
    pending: Option<Receiver<Done>>,
    toast: Option<Toast>,
    errors: Vec<(String, String)>,
    about: Option<(String, String)>,
    review: Option<Vec<(PlannedChange, String)>>,
    confirm_restore: bool,
}

impl WinApp {
    fn new(env: Env) -> Self {
        let model = collect_all(&env);
        WinApp {
            env,
            model: Some(model),
            view: View::Overview,
            search: String::new(),
            busy: None,
            pending: None,
            toast: None,
            errors: Vec::new(),
            about: None,
            review: None,
            confirm_restore: false,
        }
    }

    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(done) => {
                self.pending = None;
                self.busy = None;
                self.model = Some(done.model);
                if !done.report.errors.is_empty() {
                    self.errors = done.report.errors;
                } else if let Some(note) = done.note {
                    self.toast = Some(Toast { msg: note, undo: None });
                } else if !done.report.applied.is_empty() {
                    let msg = if done.report.applied.len() == 1 {
                        let id = &done.report.applied[0];
                        let title = self
                            .model
                            .as_ref()
                            .and_then(|m| m.setting(id))
                            .map(|s| format!("Changed \"{}\" to {}", s.title, s.current_label()))
                            .unwrap_or_else(|| "Changed 1 setting".into());
                        title
                    } else {
                        format!("Changed {} settings", done.report.applied.len())
                    };
                    self.toast = Some(Toast { msg, undo: Some(done.report.batch) });
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.pending = None;
                self.busy = None;
                self.errors = vec![(String::new(), "The change crashed.".into())];
            }
        }
    }

    fn start_task<F>(&mut self, ctx: &egui::Context, label: &str, work: F)
    where
        F: FnOnce(&Env) -> (Report, Option<String>) + Send + 'static,
    {
        if self.busy.is_some() || self.pending.is_some() {
            self.toast = Some(Toast { msg: "Please wait until the previous change is finished.".into(), undo: None });
            return;
        }
        let env = self.env.clone();
        let (tx, rx) = channel();
        self.pending = Some(rx);
        self.busy = Some(label.to_string());
        self.toast = None;
        ctx.request_repaint();
        std::thread::spawn(move || {
            let (report, note) = work(&env);
            let model = collect_all(&env);
            let _ = tx.send(Done { report, note, model });
        });
    }

    fn start_apply(&mut self, ctx: &egui::Context, changes: Vec<PlannedChange>) {
        if changes.is_empty() {
            return;
        }
        self.start_task(ctx, "Applying changes...", move |env| {
            let report = engine::apply(env, &changes, &UacHelper, None);
            (report, None)
        });
    }

    fn setting_changed(&mut self, ctx: &egui::Context, id: &str, v: Value) {
        let planned = {
            let Some(m) = self.model.as_ref() else { return };
            let Some(s) = m.setting(id) else { return };
            if s.current.value() == Some(&v) {
                return;
            }
            engine::plan(m, s, &v)
        };
        match planned {
            Ok(c) => self.start_apply(ctx, vec![c]),
            Err(e) => self.errors = vec![(String::new(), e)],
        }
    }

    fn handle_actions(&mut self, ctx: &egui::Context, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Open(v) => {
                    self.view = v;
                    self.search.clear();
                }
                Action::Change(id, v) => self.setting_changed(ctx, &id, v),
                Action::Recommend(scope) => {
                    let Some(m) = self.model.as_ref() else { continue };
                    let selected: Vec<&Setting> = m.settings.iter().filter(|s| in_scope(m, s, &scope)).collect();
                    let mut list = Vec::new();
                    for s in selected.iter().filter(|s| s.differs_from_recommended() && s.is_editable()) {
                        let Some(rec) = s.recommended.as_ref() else { continue };
                        if let Ok(c) = engine::plan(m, s, rec) {
                            let line = format!("\"{}\": {} to {}", s.title, s.current_label(), s.value_label(rec));
                            list.push((c, line));
                        }
                    }
                    if list.is_empty() {
                        self.toast = Some(Toast { msg: "Nothing to change here: everything already matches the recommended values.".into(), undo: None });
                    } else {
                        self.review = Some(list);
                    }
                }
                Action::AboutSetting(id) => {
                    if let Some(s) = self.model.as_ref().and_then(|m| m.setting(&id)) {
                        let text = s.about.clone().unwrap_or_else(|| s.explanation.clone());
                        self.about = Some((s.title.clone(), text));
                    }
                }
                Action::ClearToast => self.toast = None,
                Action::Undo(batch) => {
                    self.start_task(ctx, "Undoing...", move |env| {
                        let report = engine::undo_batch(env, batch, &UacHelper);
                        let note = if report.errors.is_empty() { Some("Undone".into()) } else { None };
                        (report, note)
                    });
                }
                Action::AskRestore => self.confirm_restore = true,
                Action::Reload => {
                    if self.busy.is_none() {
                        self.model = Some(collect_all(&self.env));
                        self.toast = Some(Toast { msg: "Reloaded".into(), undo: None });
                    }
                }
            }
        }
    }
}

impl eframe::App for WinApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        if self.busy.is_some() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
        let model = self.model.clone();
        let busy = self.busy.is_some();
        let mut actions: Vec<Action> = Vec::new();

        // ------------------------------------------------------------ top bar
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("Privacy Panel");
                ui.add_space(12.0);
                if ui.button("Overview").clicked() {
                    actions.push(Action::Open(View::Overview));
                }
                if ui.button("History").clicked() {
                    actions.push(Action::Open(View::History));
                }
                if ui.add_enabled(!busy, egui::Button::new("Reload")).clicked() {
                    actions.push(Action::Reload);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("Search settings and apps")
                            .desired_width(260.0),
                    );
                    if self.busy.is_some() {
                        ui.spinner();
                    }
                });
            });
            ui.add_space(4.0);
        });

        // ------------------------------------------------------------ side bar
        if let Some(m) = &model {
            egui::SidePanel::left("side").resizable(false).default_width(250.0).show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space(6.0);
                    ui.strong("Sections");
                    for sec in Section::all() {
                        let n = m.settings.iter().filter(|s| s.section == *sec).count();
                        if n == 0 {
                            continue;
                        }
                        let sel = self.view == View::Section(*sec) && self.search.is_empty();
                        if ui.selectable_label(sel, format!("{} ({n})", sec.label())).clicked() {
                            actions.push(Action::Open(View::Section(*sec)));
                        }
                    }
                    ui.add_space(10.0);
                    ui.strong("Categories");
                    for cat in Category::all() {
                        let n = m.settings.iter().filter(|s| s.category == *cat).count();
                        if n == 0 {
                            continue;
                        }
                        let sel = self.view == View::Category(*cat) && self.search.is_empty();
                        if ui.selectable_label(sel, format!("{} ({n})", cat.label())).clicked() {
                            actions.push(Action::Open(View::Category(*cat)));
                        }
                    }
                    ui.add_space(10.0);
                    ui.strong("Apps and areas");
                    for app in &m.apps {
                        let n = m.settings_for_app(&app.id).count();
                        let sel = self.view == View::App(app.id.clone()) && self.search.is_empty();
                        let label = if n == 0 { app.name.clone() } else { format!("{} ({n})", app.name) };
                        if ui.selectable_label(sel, label).clicked() {
                            actions.push(Action::Open(View::App(app.id.clone())));
                        }
                    }
                    ui.add_space(12.0);
                });
            });
        }

        // ------------------------------------------------------------ bottom bar (toast / busy)
        if self.toast.is_some() || self.busy.is_some() {
            egui::TopBottomPanel::bottom("bottom").show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if let Some(b) = &self.busy {
                        ui.spinner();
                        ui.label(b);
                        if b.starts_with("Applying") {
                            ui.weak("Administrator changes ask for approval (UAC) once.");
                        }
                    } else if let Some(t) = &self.toast {
                        ui.label(&t.msg);
                        if let Some(batch) = t.undo {
                            if ui.add_enabled(!busy, egui::Button::new("Undo")).clicked() {
                                actions.push(Action::Undo(batch));
                            }
                        }
                        if ui.button("Dismiss").clicked() {
                            actions.push(Action::ClearToast);
                        }
                    }
                });
                ui.add_space(4.0);
            });
        }

        // ------------------------------------------------------------ central
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(m) = &model else {
                ui.spinner();
                return;
            };
            if !self.search.trim().is_empty() {
                let q = self.search.trim().to_lowercase();
                let matches: Vec<&Setting> = m
                    .settings
                    .iter()
                    .filter(|s| {
                        let app = m.app(&s.app_id).map(|a| a.name.to_lowercase()).unwrap_or_default();
                        s.title.to_lowercase().contains(&q)
                            || s.explanation.to_lowercase().contains(&q)
                            || s.id.to_lowercase().contains(&q)
                            || app.contains(&q)
                    })
                    .collect();
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.heading(format!("Search: \"{}\"", self.search.trim()));
                    ui.label(format!("{} settings match.", matches.len()));
                    ui.add_space(4.0);
                    draw_settings(ui, m, &matches, busy, &mut actions);
                    draw_recommend_bar(ui, m, busy, ScopeFilter::Search(q), &[], &mut actions);
                });
                return;
            }
            match &self.view {
                View::Overview => {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.heading("Overview");
                        ui.add_space(4.0);
                        let total = m.settings.iter().filter(|s| matches!(s.kind, Kind::Bool | Kind::Choice(_))).count();
                        let differ = m.settings.iter().filter(|s| s.differs_from_recommended()).count();
                        let admin = m.settings.iter().filter(|s| s.scope() == Scope::Admin).count();
                        ui.label(format!(
                            "{total} privacy switches found on this computer. {differ} differ from the recommended value. {admin} of them need administrator approval (UAC) to change."
                        ));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!busy, egui::Button::new("Apply recommended changes")).clicked() {
                                actions.push(Action::Recommend(ScopeFilter::All));
                            }
                            ui.weak("Nothing is changed without asking first: you get a list to review.");
                        });
                        ui.add_space(10.0);
                        ui.separator();
                        ui.strong("What is covered");
                        ui.label("Browsers and mail per profile: Firefox, LibreWolf, Floorp, Waterfox, Zen and Thunderbird, plus Brave, Chrome, Chromium, Vivaldi, Edge and Opera. Optional browser policies locked for every user. Settings for VLC, LibreOffice, GIMP, Audacity, Transmission, Heroic, FileZilla, VS Code and VSCodium. Every other app with a Start menu shortcut is listed too, and where Privacy Panel knows no settings for an app it says so.");
                        ui.label("Windows Settings switches stored for your account, Group Policy and device-wide values that apply to every account, background services and network protocols, crash dumps, and the permission switches Windows keeps for each app (camera, microphone, location, contacts, calendar, email, phone calls and notification access).");
                        ui.add_space(8.0);
                        ui.strong("Where the values come from");
                        ui.label("Browser profiles: the profile folders under %APPDATA% and %LOCALAPPDATA% (prefs.js, Preferences and Local State). App settings: their own configuration files under %APPDATA% and %LOCALAPPDATA%.");
                        ui.label("Settings: HKEY_CURRENT_USER (AdvertisingInfo, Privacy, ContentDeliveryManager, Explorer, Search, CapabilityAccessManager and others).");
                        ui.label("Group Policy and device values: HKEY_LOCAL_MACHINE (SOFTWARE\\Policies and the ConsentStore for all users).");
                        ui.label("Every change is recorded in history.jsonl under %LOCALAPPDATA%\\privacy-panel, so it can be undone.");
                        ui.add_space(10.0);
                        ui.strong("Sections");
                        for sec in Section::all() {
                            let list: Vec<&Setting> = m.settings.iter().filter(|s| s.section == *sec).collect();
                            if list.is_empty() {
                                continue;
                            }
                            let diff = list.iter().filter(|s| s.differs_from_recommended()).count();
                            ui.horizontal(|ui| {
                                if ui.link(format!("{} ({})", sec.label(), list.len())).clicked() {
                                    actions.push(Action::Open(View::Section(*sec)));
                                }
                                ui.weak(format!("{diff} differ from recommended"));
                            });
                        }
                    });
                }
                View::Section(sec) => {
                    let list: Vec<&Setting> = m.settings.iter().filter(|s| s.section == *sec).collect();
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.heading(sec.label());
                        ui.label(privacy_core::about::section(*sec));
                        draw_recommend_bar(ui, m, busy, ScopeFilter::Section(*sec), &list, &mut actions);
                        draw_settings(ui, m, &list, busy, &mut actions);
                    });
                }
                View::Category(cat) => {
                    let list: Vec<&Setting> = m.settings.iter().filter(|s| s.category == *cat).collect();
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.heading(cat.label());
                        ui.label(privacy_core::about::category(*cat));
                        draw_recommend_bar(ui, m, busy, ScopeFilter::Category(*cat), &list, &mut actions);
                        draw_settings(ui, m, &list, busy, &mut actions);
                    });
                }
                View::App(id) => {
                    let list: Vec<&Setting> = m.settings.iter().filter(|s| s.app_id == *id).collect();
                    let name = m.app(id).map(|a| a.name.clone()).unwrap_or_else(|| id.clone());
                    let about = m.app(id).and_then(|a| a.about.clone()).or_else(|| m.app(id).and_then(|a| a.comment.clone()));
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.heading(&name);
                        if let Some(t) = about {
                            ui.label(t);
                        }
                        if list.is_empty() {
                            ui.add_space(6.0);
                            ui.label("Privacy Panel knows no settings for this app, so nothing is guessed or offered.");
                            ui.add_space(6.0);
                            return;
                        }
                        draw_recommend_bar(ui, m, busy, ScopeFilter::App(id.clone()), &list, &mut actions);
                        draw_settings(ui, m, &list, busy, &mut actions);
                    });
                }
                View::History => {
                    let batches = history::batches(&self.env);
                    let undone = history::undone_ids(&self.env);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.heading("History");
                        ui.label("Every change is recorded with its before and after values. Undo puts a batch back; Restore everything puts every changed setting back to how it was before Privacy Panel first touched it.");
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!busy, egui::Button::new("Restore everything")).clicked() {
                                actions.push(Action::AskRestore);
                            }
                        });
                        ui.separator();
                        if batches.is_empty() {
                            ui.label("No changes recorded yet.");
                        }
                        for b in &batches {
                            let is_undone = undone.contains(&b.id);
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let kind = if b.undo_of.is_some() { "Undo of an earlier change" } else { "Change" };
                                ui.strong(format!("{kind} ({} settings)", b.entries.len()));
                            });
                            for e in &b.entries {
                                ui.label(format!("  {} ({})", e.title, e.app_name));
                            }
                            if is_undone {
                                ui.weak("Already undone.");
                            } else if ui.add_enabled(!busy, egui::Button::new("Undo")).clicked() {
                                actions.push(Action::Undo(b.id));
                            }
                            ui.separator();
                        }
                    });
                }
            }
        });

        self.handle_actions(ctx, actions);

        // ------------------------------------------------------------ modals
        if let Some((title, text)) = self.about.clone() {
            let mut close = false;
            egui::Window::new("What is this?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .default_width(460.0)
                .show(ctx, |ui| {
                    ui.heading(&title);
                    ui.add_space(4.0);
                    ui.label(&text);
                    ui.add_space(8.0);
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                });
            if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.about = None;
            }
        }

        if !self.errors.is_empty() {
            let mut close = false;
            let heading = if self.errors.len() == 1 {
                "The change could not be made"
            } else {
                "Some changes could not be made"
            };
            egui::Window::new(heading)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .default_width(460.0)
                .show(ctx, |ui| {
                    for (t, e) in &self.errors {
                        if t.is_empty() {
                            ui.label(e);
                        } else {
                            ui.label(format!("{t}: {e}"));
                        }
                    }
                    ui.add_space(8.0);
                    if ui.button("OK").clicked() {
                        close = true;
                    }
                });
            if close {
                self.errors.clear();
            }
        }

        if let Some(list) = self.review.clone() {
            let mut cancel = false;
            let mut confirm = false;
            egui::Window::new("Review changes")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .default_width(560.0)
                .show(ctx, |ui| {
                    ui.label(format!("{} settings will be changed to their recommended value:", list.len()));
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        for (_, line) in &list {
                            ui.label(line);
                        }
                    });
                    let admin = list.iter().any(|(c, _)| c.target.is_admin());
                    if admin {
                        ui.add_space(4.0);
                        ui.weak("Rows marked as Group Policy or all users are changed together after one administrator approval (UAC).");
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                        if ui.add_enabled(!busy, egui::Button::new(format!("Apply {} changes", list.len()))).clicked() {
                            confirm = true;
                        }
                    });
                });
            if cancel {
                self.review = None;
            } else if confirm {
                if let Some(list) = self.review.take() {
                    let changes: Vec<PlannedChange> = list.into_iter().map(|(c, _)| c).collect();
                    self.start_apply(ctx, changes);
                }
            }
        }

        if self.confirm_restore {
            let mut cancel = false;
            let mut go = false;
            egui::Window::new("Restore everything?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .default_width(460.0)
                .show(ctx, |ui| {
                    ui.label("Every setting Privacy Panel has changed is put back to the value it had before. Settings that need administrator approval ask for UAC once.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                        if ui.add_enabled(!busy, egui::Button::new("Restore everything")).clicked() {
                            go = true;
                        }
                    });
                });
            if cancel {
                self.confirm_restore = false;
            } else if go {
                self.confirm_restore = false;
                self.start_task(ctx, "Restoring everything...", move |env| {
                    let report = engine::restore_everything(env, &UacHelper);
                    let note = if report.errors.is_empty() { Some("Everything is back as it was".into()) } else { None };
                    (report, note)
                });
            }
        }
    }
}

fn in_scope(m: &Model, s: &Setting, scope: &ScopeFilter) -> bool {
    match scope {
        ScopeFilter::All => true,
        ScopeFilter::Section(sec) => s.section == *sec,
        ScopeFilter::Category(cat) => s.category == *cat,
        ScopeFilter::App(id) => s.app_id == *id,
        ScopeFilter::Search(q) => {
            let app = m.app(&s.app_id).map(|a| a.name.to_lowercase()).unwrap_or_default();
            s.title.to_lowercase().contains(q)
                || s.explanation.to_lowercase().contains(q)
                || s.id.to_lowercase().contains(q)
                || app.contains(q)
        }
    }
}

fn draw_recommend_bar(
    ui: &mut egui::Ui,
    _m: &Model,
    busy: bool,
    scope: ScopeFilter,
    list: &[&Setting],
    actions: &mut Vec<Action>,
) {
    let diff = list.iter().filter(|s| s.differs_from_recommended() && s.is_editable()).count();
    if diff > 0 {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.add_enabled(!busy, egui::Button::new(format!("Apply {diff} recommended changes"))).clicked() {
                actions.push(Action::Recommend(scope));
            }
            ui.weak("You get a list to review before anything changes.");
        });
    }
    ui.add_space(4.0);
}

fn draw_settings(ui: &mut egui::Ui, m: &Model, settings: &[&Setting], busy: bool, actions: &mut Vec<Action>) {
    if settings.is_empty() {
        ui.label("No settings here.");
        return;
    }
    // Group by app in the order the model lists apps, keeping the model's row order
    // inside each app and each group.
    let mut app_ids: Vec<String> = Vec::new();
    for s in settings {
        if !app_ids.contains(&s.app_id) {
            app_ids.push(s.app_id.clone());
        }
    }
    for app_id in app_ids {
        let rows: Vec<&Setting> = settings.iter().copied().filter(|s| s.app_id == app_id).collect();
        let app_name = m.app(&app_id).map(|a| a.name.clone()).unwrap_or_else(|| app_id.clone());
        ui.add_space(8.0);
        ui.heading(&app_name);
        let mut groups: Vec<Option<String>> = Vec::new();
        for s in &rows {
            if !groups.contains(&s.group) {
                groups.push(s.group.clone());
            }
        }
        for g in groups {
            let grows: Vec<&Setting> = rows.iter().copied().filter(|s| s.group == g).collect();
            if let Some(g) = &g {
                ui.add_space(4.0);
                ui.strong(g);
            }
            ui.add_space(2.0);
            for s in grows {
                setting_row(ui, s, busy, actions);
            }
        }
    }
}

fn setting_row(ui: &mut egui::Ui, s: &Setting, busy: bool, actions: &mut Vec<Action>) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(&s.title);
        if s.scope() == Scope::Admin {
            ui.weak("All users / policy (needs UAC)");
        }
    });
    ui.label(egui::RichText::new(&s.explanation).small().weak());
    ui.horizontal_wrapped(|ui| {
        let editable = s.is_editable() && !busy;
        match &s.kind {
            Kind::Bool => {
                let mut on = s.current.value().and_then(|v| v.as_bool()).unwrap_or(false);
                let label = if on { "On" } else { "Off" };
                if ui.add_enabled(editable, egui::Checkbox::new(&mut on, label)).changed() {
                    actions.push(Action::Change(s.id.clone(), Value::Bool(on)));
                }
            }
            Kind::Choice(opts) => {
                let cur = s.current.value().cloned();
                let text = cur
                    .as_ref()
                    .map(|v| s.value_label(v))
                    .unwrap_or_else(|| "Not known".into());
                ui.add_enabled_ui(editable, |ui| {
                    egui::ComboBox::from_id_salt(&s.id).selected_text(text).show_ui(ui, |ui| {
                        for o in opts {
                            let v = Value::Choice(o.id.clone());
                            let sel = cur.as_ref() == Some(&v);
                            if ui.selectable_label(sel, &o.label).clicked() && !sel {
                                actions.push(Action::Change(s.id.clone(), v));
                            }
                        }
                    });
                });
            }
            Kind::Info | Kind::Action(_) => {}
        }
        if let Some(app) = &s.blocked_by {
            ui.label(format!("Close {app} first"));
        } else if !matches!(s.kind, Kind::Info | Kind::Action(_)) {
            ui.weak(format!("Now: {}", s.current_label()));
        }
        if ui.small_button("What is this?").clicked() {
            actions.push(Action::AboutSetting(s.id.clone()));
        }
    });
    ui.separator();
}
