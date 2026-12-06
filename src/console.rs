// SPDX-License-Identifier: Apache-2.0

//! 调试打印的**前端**：格式化 + `print!` / `println!` 宏。
//!
//! 这一层只认识 `Sink`（能输出一个字节的东西），不认识任何寄存器。
//! 换底层驱动（NS16550 / SBI DBCN / semihosting / 别的 UART）时，
//! 本文件不需要改动——只要新驱动 `impl Sink` 并在启动时 `install`。

use core::fmt::{self, Write};

/// 字节输出的最小抽象。所有具体驱动都实现它。
///
/// 只要求"能写一个字节"，缓冲、flush、锁都留给实现自己决定。
pub trait Sink: Sync {
    fn put(&self, byte: u8);
}

/// 未安装驱动时的空实现：静默丢弃，保证 `print!` 永远不会炸。
struct NullSink;

impl Sink for NullSink {
    fn put(&self, _byte: u8) {}
}

static NULL_SINK: NullSink = NullSink;

/// 已安装的后端。用 `Once` 而不是 `static mut`：无 unsafe，且天然只写一次。
static SLOT: spin::Once<&'static dyn Sink> = spin::Once::new();

/// 串口只有一份，多 hart 并发打印会按字节交错；这把锁把**整条格式化输出**圈起来。
///
/// trap 处理路径也会打印，而 trap 可能恰好打断一个正在打印的上下文——自旋会死锁。
/// 所以用 `try_lock`：拿不到锁就降级为"不加锁直接写"（可能交错，但机器还活着）。
static PRINT_LOCK: spin::Mutex<()> = spin::Mutex::new(());

/// 安装后端驱动。**只有第一次调用生效**，重复调用被忽略。
pub fn install(sink: &'static dyn Sink) {
    SLOT.call_once(|| sink);
}

fn current() -> &'static dyn Sink {
    match SLOT.get() {
        Some(sink) => *sink,
        None => &NULL_SINK,
    }
}

struct Writer {
    sink: &'static dyn Sink,
}

impl Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            // 串口终端需要 CRLF；放在这一层，驱动保持字节忠实。
            if byte == b'\n' {
                self.sink.put(b'\r');
            }
            self.sink.put(byte);
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    // 锁整条消息（而不是锁单个字节），否则两个 hart 的片段仍会交错。
    let mut writer = Writer { sink: current() };
    match PRINT_LOCK.try_lock() {
        Some(_guard) => {
            let _ = writer.write_fmt(args);
        }
        // 在 trap 里重入打印（或别人正持锁）：宁可交错，也不死锁。
        None => {
            let _ = writer.write_fmt(args);
        }
    }
}

/// 格式化打印，不换行。用法同 `std::print!`。
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::console::_print(format_args!($($arg)*)));
}

/// 格式化打印并换行。用法同 `std::println!`。
#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}
