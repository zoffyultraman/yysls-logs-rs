use gpui::prelude::*;
use gpui::{Context, Window, div, px, rgb, rgba};
use std::path::PathBuf;

pub struct UploaderWindowView {
    sessions_dir: String,
    session_count: usize,
    digest_summary: String,
}

impl UploaderWindowView {
    pub fn new(digest_summary: String) -> Self {
        let dir = std::env::var("YYSLS_DATA_ROOT")
            .map(PathBuf::from)
            .ok()
            .or_else(|| std::env::var("APPDATA").ok().map(|p| PathBuf::from(p).join("YyslsLogs")))
            .map(|root| root.join("sessions"));

        let (sessions_dir, session_count) = match dir {
            Some(p) if p.is_dir() => {
                let count = std::fs::read_dir(&p)
                    .map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()).count())
                    .unwrap_or(0);
                (p.to_string_lossy().into_owned(), count)
            }
            Some(p) => (format!("{} (尚未创建)", p.display()), 0),
            None => ("未检测到 %APPDATA%\\YyslsLogs\\sessions".to_string(), 0),
        };

        Self {
            sessions_dir,
            session_count,
            digest_summary,
        }
    }
}

impl Render for UploaderWindowView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .p(px(20.0))
            .font_family("Microsoft YaHei UI")
            .bg(rgb(0x11151d))
            .text_color(rgb(0xeaf0f6))
            .child(
                div()
                    .text_size(px(18.0))
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(rgb(0xf5cf83))
                    .child("燕云 LOGS · Rust + GPUI 上传工作台（Phase 0 入口验证）"),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(6.0))
                    .bg(rgba(0xffffff0a))
                    .border_1()
                    .border_color(rgba(0xffffff1a))
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .text_size(px(13.0))
                    .child("本入口严格遵守不启动抓包采集原则，与主采集器共享同一个原生二进制。")
                    .child(format!("本地会话目录：{}", self.sessions_dir))
                    .child(format!("检测到历史会话文件夹：{} 个", self.session_count))
                    .child(format!("配置校验状态：{}", self.digest_summary)),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(rgb(0x95a8bd))
                    .child("Phase 1–4 将陆续接入：选场次隔离导出 .yylogs、本地预解析 .parsed.yylogs、yylogs.dreemurr.net 分片断点续传与缓存清理。"),
            )
    }
}
