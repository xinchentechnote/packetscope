#![no_main]

//! Fuzz 目标：chat.psl 编译产物对任意帧字节执行解释器。
//! 断言：任意输入不 panic、不越界（步数上限兜底）。

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    const CHAT: &str = include_str!("../../protocols/examples/chat.psl");
    let Ok(schema) = packet_dsl::parse(CHAT) else {
        return;
    };
    if packet_dsl::validate(&schema).is_err() {
        return;
    }
    let mut compiler = packet_parser::ProgramCompiler::new(&schema);
    let programs = compiler.compile_all();
    let enums = schema.enums.clone();
    let frame = bytes::Bytes::copy_from_slice(data);
    for p in programs.values() {
        let _ = packet_parser::run(p, &frame, 0, &enums);
    }
});
