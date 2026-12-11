//! packetscope GUI 入口。
//!
//! Phase 1：空窗口骨架（工具栏占位 + 中央提示 + 状态栏）。
//! 布局目标形态见 docs/architecture.md §12；Phase 2 起接入 packet-core：
//! Packet List / Protocol Tree / Hex Dump 三视图。
//!
//! 注：eframe 0.38 起 `App` 的必需方法为 `ui(&mut self, ui, frame)`
//! （根 Ui 由框架提供），逻辑钩子走可选的 `logic(ctx, frame)`。

use eframe::egui;

fn main() {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    if let Err(err) = eframe::run_native(
        "PacketScope",
        options,
        Box::new(|_cc| Ok(Box::new(PacketScopeApp::default()))),
    ) {
        eprintln!("PacketScope 启动失败: {err}");
        std::process::exit(1);
    }
}

/// 应用状态。Phase 2 起持有 packet-core 引擎句柄与事件接收端。
#[derive(Default)]
struct PacketScopeApp {
    /// 过滤表达式输入缓冲。
    filter: String,
}

impl eframe::App for PacketScopeApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // ── 顶部工具栏（Phase 2/4/5 逐项接入真实功能）────────────────
        ui.horizontal(|ui| {
            ui.menu_button("文件", |ui| {
                ui.add_enabled(false, egui::Button::new("打开 PCAP…（Phase 2）"));
                if ui.add_enabled(false, egui::Button::new("退出")).clicked() {
                    // 接入 real 行为时启用按钮并调用 ui.ctx().send_viewport_cmd
                }
            });
            ui.separator();
            ui.add_enabled(false, egui::Button::new("▶ 开始抓包（Phase 5）"));
            ui.add_enabled(false, egui::Button::new("■ 停止（Phase 5）"));
            ui.separator();
            ui.add_enabled(false, egui::Button::new("协议 Schema: （Phase 4）"));
        });

        ui.separator();

        // 过滤输入框（独立一层，避免嵌套闭包借用冲突）
        ui.horizontal(|ui| {
            ui.label("过滤:");
            let _ = ui.add_enabled(false, egui::TextEdit::singleline(&mut self.filter));
        });

        ui.separator();

        // ── 中央占位：三视图区域 ─────────────────────────────────────
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.3);
            ui.heading("PacketScope");
            ui.label("尚未加载任何数据");
            ui.small(
                "打开 PCAP 文件或开始抓包后，这里将显示\nPacket List / Protocol Tree / Hex Dump 三视图。",
            );
        });

        // ── 底部状态栏 ──────────────────────────────────────────────
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.separator();
            ui.label("Phase 1 骨架 · packets: 0 · flows: 0 · messages: 0");
        });
    }
}
