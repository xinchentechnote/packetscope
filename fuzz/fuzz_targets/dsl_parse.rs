#![no_main]

//! Fuzz 目标：PSL 词法/语法解析 + 语义校验。
//! 断言：任意输入不 panic、不越界、不无限循环（guard 上限兜底）。

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    // 解析 → 校验（错误路径全部安全返回）
    if let Ok(schema) = packet_dsl::parse(src) {
        let _ = packet_dsl::validate(&schema);
    }
});
