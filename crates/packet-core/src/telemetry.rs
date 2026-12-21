//! 日志初始化（CLI / GUI main 统一调用）。
//!
//! 级别由 `RUST_LOG` 环境变量控制（`tracing` 生态标准），缺省 `info`。
//! 重复调用（例如 CLI 测试内多次 main）安全：全局订阅只装一次。

/// 初始化 tracing 订阅。幂等。
pub fn init() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}
