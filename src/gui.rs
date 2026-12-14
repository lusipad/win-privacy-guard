use crate::core::{
    self, CheckResult, ClaudeAuditReport, ClaudeCleanupReport, FixOutcome,
};
use chrono::Local;
use eframe::egui;
use std::collections::BTreeSet;
use std::fs;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Network,
    Claude,
}

enum WorkerEvent {
    Log(String),
    FullAuditDone(Vec<CheckResult>, Result<ClaudeAuditReport, String>),
    NetworkAuditDone(Vec<CheckResult>),
    NetworkFixDone(Vec<FixOutcome>, Vec<CheckResult>),
    RollbackDone(Vec<FixOutcome>, Vec<CheckResult>),
    ClaudeAuditDone(Result<ClaudeAuditReport, String>),
    ClaudeCleanDone(Result<ClaudeCleanupReport, String>, Result<ClaudeAuditReport, String>),
}

#[derive(Clone)]
enum PendingConfirm {
    FixNetwork(Vec<String>),
    RollbackNetwork,
    CleanClaude(Vec<String>),
}

struct PrivacyGuardGui {
    tab: ActiveTab,
    is_admin: bool,
    busy: bool,
    net_results: Vec<CheckResult>,
    selected_fix_ids: BTreeSet<String>,
    claude_audit: Option<ClaudeAuditReport>,
    scope_cache: bool,
    scope_account: bool,
    logs: Vec<String>,
    toast: Option<(String, bool)>,
    confirm: Option<PendingConfirm>,
    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
}

impl PrivacyGuardGui {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_cjk_fonts(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let mut app = Self {
            tab: ActiveTab::Network,
            is_admin: core::is_admin(),
            busy: false,
            net_results: Vec::new(),
            selected_fix_ids: BTreeSet::new(),
            claude_audit: None,
            scope_cache: true,
            scope_account: false,
            logs: Vec::new(),
            toast: None,
            confirm: None,
            tx,
            rx,
        };
        app.trigger_full_audit();
        app
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{ts}] {}", msg.into()));
        if self.logs.len() > 300 {
            let drain = self.logs.len() - 300;
            self.logs.drain(0..drain);
        }
    }

    fn selected_claude_scopes(&self) -> Vec<String> {
        let mut scopes = Vec::new();
        if self.scope_cache {
            scopes.push("cache".into());
        }
        if self.scope_account {
            scopes.push("account".into());
        }
        scopes
    }

    fn trigger_full_audit(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.push_log("开始执行全量只读体检（网络防泄漏 + Claude 本机审计）...");
        let tx = self.tx.clone();
        let scopes = {
            let s = self.selected_claude_scopes();
            if s.is_empty() { vec!["cache".into()] } else { s }
        };
        thread::spawn(move || {
            let home = core::user_home();
            let net = core::audit_network_and_privacy(&home);
            let ca = core::audit_claude(&home, &scopes);
            let _ = tx.send(WorkerEvent::FullAuditDone(net, ca));
        });
    }

    fn trigger_network_audit(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.push_log("开始执行网络与浏览器防泄漏体检...");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let home = core::user_home();
            let net = core::audit_network_and_privacy(&home);
            let _ = tx.send(WorkerEvent::NetworkAuditDone(net));
        });
    }

    fn trigger_network_fix(&mut self, ids: Vec<String>) {
        if self.busy || ids.is_empty() {
            return;
        }
        self.busy = true;
        self.push_log(format!("开始自动修复 {} 项: {:?}", ids.len(), ids));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let home = core::user_home();
            let outcomes = core::apply_network_fixes(Some(&ids), &home, |m| {
                let _ = tx.send(WorkerEvent::Log(m.to_string()));
            });
            let net = core::audit_network_and_privacy(&home);
            let _ = tx.send(WorkerEvent::NetworkFixDone(outcomes, net));
        });
    }

    fn trigger_rollback(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.push_log("正在恢复系统默认网络与策略设置...");
        let tx = self.tx.clone();
        thread::spawn(move || {
            let home = core::user_home();
            let outcomes = core::rollback_network_fixes(|m| {
                let _ = tx.send(WorkerEvent::Log(m.to_string()));
            });
            let net = core::audit_network_and_privacy(&home);
            let _ = tx.send(WorkerEvent::RollbackDone(outcomes, net));
        });
    }

    fn trigger_claude_audit(&mut self) {
        if self.busy {
            return;
        }
        let scopes = self.selected_claude_scopes();
        if scopes.is_empty() {
            self.claude_audit = Some(ClaudeAuditReport {
                running_processes: Vec::new(),
                scopes: Vec::new(),
                move_candidates: Vec::new(),
                edit_candidates: Vec::new(),
            });
            return;
        }
        self.busy = true;
        self.push_log(format!("开始只读审计 Claude 环境 ({:?})...", scopes));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let home = core::user_home();
            let res = core::audit_claude(&home, &scopes);
            let _ = tx.send(WorkerEvent::ClaudeAuditDone(res));
        });
    }

    fn trigger_claude_clean(&mut self, scopes: Vec<String>) {
        if self.busy || scopes.is_empty() {
            return;
        }
        self.busy = true;
        self.push_log(format!("开始备份校验并清理 Claude 环境 ({:?})...", scopes));
        let tx = self.tx.clone();
        thread::spawn(move || {
            let home = core::user_home();
            let clean_res = core::apply_claude_cleanup(
                &home,
                &scopes,
                core::get_running_claude_processes,
                |m| {
                    let _ = tx.send(WorkerEvent::Log(m.to_string()));
                },
            );
            let re_audit = core::audit_claude(&home, &scopes);
            let _ = tx.send(WorkerEvent::ClaudeCleanDone(clean_res, re_audit));
        });
    }

    fn poll_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::Log(m) => self.push_log(m),
                WorkerEvent::FullAuditDone(net, ca) => {
                    self.busy = false;
                    self.update_net_results(net);
                    match ca {
                        Ok(rep) => self.claude_audit = Some(rep),
                        Err(e) => self.push_log(format!("[ERROR] Claude 审计失败: {e}")),
                    }
                    self.push_log("全量只读体检完成。");
                }
                WorkerEvent::NetworkAuditDone(net) => {
                    self.busy = false;
                    self.update_net_results(net);
                    self.push_log("网络与浏览器体检完成。");
                }
                WorkerEvent::NetworkFixDone(outcomes, net) => {
                    self.busy = false;
                    self.update_net_results(net);
                    let ok_cnt = outcomes.iter().filter(|o| o.ok).count();
                    let fail_cnt = outcomes.len() - ok_cnt;
                    let msg = format!(
                        "加固完成：成功 {ok_cnt} 项，失败/跳过 {fail_cnt} 项。（如更新了浏览器策略，请重启 Chrome/Edge 或重载 chrome://policy）"
                    );
                    self.push_log(&msg);
                    self.toast = Some((msg, fail_cnt == 0));
                }
                WorkerEvent::RollbackDone(outcomes, net) => {
                    self.busy = false;
                    self.update_net_results(net);
                    let ok = outcomes.iter().all(|o| o.ok);
                    let msg = if ok {
                        "已恢复系统默认网络与注册表策略。".to_string()
                    } else {
                        "恢复过程中有部分项失败，请查看下方日志。".to_string()
                    };
                    self.push_log(&msg);
                    self.toast = Some((msg, ok));
                }
                WorkerEvent::ClaudeAuditDone(res) => {
                    self.busy = false;
                    match res {
                        Ok(rep) => {
                            self.push_log(format!(
                                "Claude 审计完成：待移出 {} 项，待清字段 {} 个 JSON。",
                                rep.move_candidates.len(),
                                rep.edit_candidates.len()
                            ));
                            self.claude_audit = Some(rep);
                        }
                        Err(e) => {
                            self.push_log(format!("[ERROR] {e}"));
                            self.toast = Some((format!("审计失败: {e}"), false));
                        }
                    }
                }
                WorkerEvent::ClaudeCleanDone(clean_res, audit_res) => {
                    self.busy = false;
                    if let Ok(rep) = audit_res {
                        self.claude_audit = Some(rep);
                    }
                    match clean_res {
                        Ok(rep) => {
                            let msg = format!(
                                "Claude 清理完成（{}）：移出 {} 项，清理 {} 个 JSON。备份: {}",
                                rep.status,
                                rep.moved.len(),
                                rep.edited.len(),
                                rep.backup.as_deref().unwrap_or("无")
                            );
                            self.push_log(&msg);
                            self.toast = Some((msg, true));
                        }
                        Err(e) => {
                            let msg = format!("清理中止: {e}");
                            self.push_log(&msg);
                            self.toast = Some((msg, false));
                        }
                    }
                }
            }
        }
    }

    fn update_net_results(&mut self, net: Vec<CheckResult>) {
        self.selected_fix_ids.clear();
        for r in &net {
            if r.status == "WARN" && r.fixable {
                self.selected_fix_ids.insert(r.id.clone());
            }
        }
        self.net_results = net;
    }

    fn export_report(&mut self) {
        let default_name = format!(
            "privacy-audit-{}.md",
            Local::now().format("%Y%m%d-%H%M%S")
        );
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name(&default_name)
            .add_filter("Markdown 报告", &["md"])
            .save_file()
        {
            match core::export_markdown_report(
                &self.net_results,
                self.claude_audit.as_ref(),
                &path,
            ) {
                Ok(()) => {
                    let msg = format!("已导出体检报告: {}", path.display());
                    self.push_log(&msg);
                    self.toast = Some((msg, true));
                }
                Err(e) => {
                    let msg = format!("导出失败: {e}");
                    self.push_log(&msg);
                    self.toast = Some((msg, false));
                }
            }
        }
    }
}

impl eframe::App for PrivacyGuardGui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        if self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        // Top Header
        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.heading("Win Privacy Guard");
                    let pass_cnt = self.net_results.iter().filter(|r| r.status == "PASS").count();
                    let warn_cnt = self.net_results.iter().filter(|r| r.status == "WARN").count();
                    let status_text = if self.busy {
                        "正在后台执行任务，请稍候...".to_string()
                    } else if self.net_results.is_empty() {
                        "等待体检...".to_string()
                    } else {
                        format!(
                            "网络防泄漏体检：通过 {pass_cnt} 项 | 存在风险 {warn_cnt} 项 | 共 {} 项",
                            self.net_results.len()
                        )
                    };
                    ui.label(egui::RichText::new(status_text).size(12.5).color(egui::Color32::GRAY));
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("导出 Markdown 报告").clicked() {
                        self.export_report();
                    }
                    if !self.is_admin && ui.button("以管理员身份重启").clicked() {
                        match core::relaunch_as_admin() {
                            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                            Err(e) => self.toast = Some((e, false)),
                        }
                    }
                    let (badge, color) = if self.is_admin {
                        ("权限：管理员 (可一键修复)", egui::Color32::from_rgb(16, 138, 62))
                    } else {
                        ("权限：普通用户 (仅只读体检)", egui::Color32::from_rgb(194, 100, 12))
                    };
                    ui.label(egui::RichText::new(badge).strong().color(color));
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, ActiveTab::Network, "1. 网络与浏览器防泄漏体检");
                ui.selectable_value(&mut self.tab, ActiveTab::Claude, "2. Claude 本机安全清理");
            });
            ui.add_space(2.0);
        });

        // Bottom Log Panel
        egui::TopBottomPanel::bottom("logs")
            .resizable(true)
            .default_height(140.0)
            .min_height(90.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("运行日志");
                    if let Some((msg, ok)) = &self.toast {
                        let col = if *ok {
                            egui::Color32::from_rgb(16, 138, 62)
                        } else {
                            egui::Color32::from_rgb(194, 65, 12)
                        };
                        ui.label(egui::RichText::new(format!("  |  {msg}")).color(col));
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &self.logs {
                            ui.label(egui::RichText::new(line).monospace().size(12.0));
                        }
                    });
            });

        // Main Center Panel
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            ActiveTab::Network => self.render_network_tab(ctx, ui),
            ActiveTab::Claude => self.render_claude_tab(ui),
        });

        // Confirmation Modal
        self.render_confirm_modal(ctx);
    }
}

impl PrivacyGuardGui {
    fn render_network_tab(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!self.busy, |ui| {
                if ui.button("一键体检").clicked() {
                    self.trigger_network_audit();
                }
                if ui.button("一键修复全部风险项").clicked() {
                    let ids: Vec<String> = self
                        .net_results
                        .iter()
                        .filter(|r| r.status == "WARN" && r.fixable)
                        .map(|r| r.id.clone())
                        .collect();
                    if ids.is_empty() {
                        self.toast = Some(("所有可自动修复项均已通过，无需修改。".into(), true));
                    } else if !self.is_admin && ids.iter().any(|i| i != "wsl_config") {
                        self.toast = Some(("需要管理员权限，请点击右上角「以管理员身份重启」。".into(), false));
                    } else {
                        self.confirm = Some(PendingConfirm::FixNetwork(ids));
                    }
                }
                if ui.button("修复勾选的项").clicked() {
                    let ids: Vec<String> = self.selected_fix_ids.iter().cloned().collect();
                    if ids.is_empty() {
                        self.toast = Some(("请先勾选至少一个支持自动修复的项目。".into(), false));
                    } else if !self.is_admin && ids.iter().any(|i| i != "wsl_config") {
                        self.toast = Some(("需要管理员权限，请点击右上角「以管理员身份重启」。".into(), false));
                    } else {
                        self.confirm = Some(PendingConfirm::FixNetwork(ids));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("恢复系统默认设置").clicked() {
                        if !self.is_admin {
                            self.toast = Some(("恢复系统默认设置需要管理员权限。".into(), false));
                        } else {
                            self.confirm = Some(PendingConfirm::RollbackNetwork);
                        }
                    }
                });
            });
        });
        ui.separator();

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("net_audit_grid")
                .striped(true)
                .num_columns(5)
                .spacing([12.0, 8.0])
                .min_col_width(40.0)
                .show(ui, |ui| {
                    ui.strong("选择");
                    ui.strong("状态");
                    ui.strong("类别");
                    ui.strong("检查项");
                    ui.strong("详情说明");
                    ui.end_row();

                    for r in &self.net_results {
                        if r.fixable {
                            let mut checked = self.selected_fix_ids.contains(&r.id);
                            if ui.checkbox(&mut checked, "").changed() {
                                if checked {
                                    self.selected_fix_ids.insert(r.id.clone());
                                } else {
                                    self.selected_fix_ids.remove(&r.id);
                                }
                            }
                        } else {
                            ui.label("只读");
                        }

                        let color = match r.status.as_str() {
                            "PASS" => egui::Color32::from_rgb(16, 138, 62),
                            "WARN" => egui::Color32::from_rgb(200, 75, 16),
                            "INFO" => egui::Color32::from_rgb(37, 99, 235),
                            _ => egui::Color32::from_rgb(185, 28, 28),
                        };
                        ui.label(egui::RichText::new(&r.status).strong().color(color));
                        ui.label(&r.category);
                        ui.label(&r.title);
                        ui.vertical(|ui| {
                            ui.label(&r.detail);
                            if r.status == "WARN" && !r.recommendation.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("建议：{}", r.recommendation))
                                        .size(11.5)
                                        .color(egui::Color32::from_rgb(180, 83, 9)),
                                );
                            }
                        });
                        ui.end_row();
                    }
                });
        });
        let _ = ctx;
    }

    fn render_claude_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let mut scope_changed = false;
            scope_changed |= ui
                .checkbox(&mut self.scope_cache, "cache（缓存、日志、stats-cache）")
                .changed();
            scope_changed |= ui
                .checkbox(
                    &mut self.scope_account,
                    "account（凭据文件 + JSON 旧账号字段，清除登录态）",
                )
                .changed();
            if scope_changed {
                self.trigger_claude_audit();
            }

            ui.add_enabled_ui(!self.busy, |ui| {
                if ui.button("只读审计").clicked() {
                    self.trigger_claude_audit();
                }
                if ui.button("备份并执行清理").clicked() {
                    let scopes = self.selected_claude_scopes();
                    if scopes.is_empty() {
                        self.toast = Some(("请至少勾选 cache 或 account。".into(), false));
                    } else {
                        let empty = self.claude_audit.as_ref().map_or(true, |a| {
                            a.move_candidates.is_empty() && a.edit_candidates.is_empty()
                        });
                        if empty {
                            self.toast = Some(("当前档位下没有需要清理的项目。".into(), true));
                        } else {
                            self.confirm = Some(PendingConfirm::CleanClaude(scopes));
                        }
                    }
                }
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("打开备份目录").clicked() {
                    let dir = core::user_home().join("ClaudeBackups");
                    if let Err(e) = core::open_folder_in_explorer(&dir) {
                        self.toast = Some((e, false));
                    }
                }
            });
        });

        ui.label(
            egui::RichText::new(
                "安全边界：清理前完整备份至 ~/ClaudeBackups/ 并逐文件校验 SHA-256；严格保留对话历史 (projects/sessions/history.jsonl)、skills、plugins、settings.json、CLAUDE.md、MCP；不改 userID/machineID；检测到 Claude 运行时自动中止。",
            )
            .size(12.0)
            .color(egui::Color32::GRAY),
        );
        ui.separator();

        if let Some(ca) = &self.claude_audit {
            if ca.running_processes.is_empty() {
                ui.label(
                    egui::RichText::new("进程守卫：未检测到 Claude 进程运行（可安全操作）")
                        .strong()
                        .color(egui::Color32::from_rgb(16, 138, 62)),
                );
            } else {
                ui.label(
                    egui::RichText::new(format!(
                        "进程守卫：检测到运行中 ({}) — 请先正常退出再执行清理",
                        ca.running_processes.join(", ")
                    ))
                    .strong()
                    .color(egui::Color32::from_rgb(185, 28, 28)),
                );
            }
            ui.add_space(6.0);

            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("claude_audit_grid")
                    .striped(true)
                    .num_columns(3)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        ui.strong("操作类型");
                        ui.strong("目标路径（相对用户目录）");
                        ui.strong("说明 / 命中字段");
                        ui.end_row();

                        for m in &ca.move_candidates {
                            ui.label("移入隔离目录");
                            ui.label(egui::RichText::new(m).monospace());
                            ui.label("先 SHA-256 备份，再移出原路径");
                            ui.end_row();
                        }
                        for e in &ca.edit_candidates {
                            ui.label("仅删白名单字段");
                            ui.label(egui::RichText::new(&e.path).monospace());
                            ui.label(format!("移除字段: {}（保留其余全部字段）", e.keys.join(", ")));
                            ui.end_row();
                        }
                        if ca.move_candidates.is_empty() && ca.edit_candidates.is_empty() {
                            ui.label(
                                egui::RichText::new("干净")
                                    .strong()
                                    .color(egui::Color32::from_rgb(16, 138, 62)),
                            );
                            ui.label("当前所选档位无待清理项");
                            ui.label("无需修改");
                            ui.end_row();
                        }
                    });
            });
        } else {
            ui.label("正在审计...");
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(action) = self.confirm.clone() else {
            return;
        };
        let (title, body) = match &action {
            PendingConfirm::FixNetwork(ids) => (
                "确认执行网络与浏览器加固",
                format!(
                    "即将自动修复以下 {} 项：\n{}\n\n所有修改均可随时一键恢复。是否继续？",
                    ids.len(),
                    ids.iter()
                        .map(|i| format!("  - {i}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
            ),
            PendingConfirm::RollbackNetwork => (
                "确认恢复系统默认设置",
                "将重新开启物理网卡 IPv6 与 NetBIOS 默认值，并清除 DNS/mDNS/Chrome/Edge/传递优化加固策略键。\n（~/.wslconfig 保留不删）\n\n是否继续？".to_string(),
            ),
            PendingConfirm::CleanClaude(scopes) => {
                let extra = if scopes.iter().any(|s| s == "account") {
                    "\n注意：已勾选 account，将清除本机登录态，后续需重新登录。"
                } else {
                    ""
                };
                (
                    "确认备份并清理 Claude 本机数据",
                    format!(
                        "所选档位：{}\n执行前会先完整备份至 ~/ClaudeBackups/ 并逐文件校验 SHA-256，保留历史对话、Skills、Plugins、MCP 与 settings.json。{}\n\n确认执行？",
                        scopes.join(", "),
                        extra
                    ),
                )
            }
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(420.0);
                ui.label(body);
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button("确认执行").clicked() {
                        self.confirm = None;
                        match action {
                            PendingConfirm::FixNetwork(ids) => self.trigger_network_fix(ids),
                            PendingConfirm::RollbackNetwork => self.trigger_rollback(),
                            PendingConfirm::CleanClaude(scopes) => self.trigger_claude_clean(scopes),
                        }
                    }
                    if ui.button("取消").clicked() {
                        self.confirm = None;
                    }
                });
            });
    }
}

fn configure_cjk_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("win_cjk".to_owned(), egui::FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "win_cjk".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("win_cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn run_gui() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1060.0, 700.0])
            .with_min_inner_size([860.0, 560.0])
            .with_title("Win Privacy Guard — 本机防泄漏体检 & Claude 安全清理"),
        ..Default::default()
    };
    eframe::run_native(
        "Win Privacy Guard",
        options,
        Box::new(|cc| Ok(Box::new(PrivacyGuardGui::new(cc)))),
    )
    .map_err(|e| e.to_string())
}
