// SPDX-License-Identifier: Apache-2.0

use core::fmt::{self, Write};

pub trait Sink: Sync {
    fn put(&self, byte: u8);
}

struct NullSink;

impl Sink for NullSink {
    fn put(&self, _byte: u8) {}
}

static NULL_SINK: NullSink = NullSink;
static SLOT: spin::Once<&'static dyn Sink> = spin::Once::new();
static PRINT_LOCK: spin::Mutex<()> = spin::Mutex::new(());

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
    let mut writer = Writer { sink: current() };
    // Use try_lock so trap-context re-entry degrades to unlocked output instead of deadlocking.
    match PRINT_LOCK.try_lock() {
        Some(_guard) => {
            let _ = writer.write_fmt(args);
        }
        None => {
            let _ = writer.write_fmt(args);
        }
    }
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::console::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}

#[macro_export]
macro_rules! vprintln {
    ($($arg:tt)*) => {{
        #[cfg(feature = "verbose")]
        $crate::println!($($arg)*);
    }};
}
