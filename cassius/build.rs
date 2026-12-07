// SPDX-License-Identifier: Apache-2.0

//! 构建脚本：链接脚本 + 重新构建的触发条件。
//!
//! 与 longinus 同样的理由：不能靠 `.cargo/config.toml` 的 `rustflags`——那是按目录继承的，
//! `AT-Field/.cargo/config.toml` 里的 `-Tlinker.ld` 会被连带继承，和 `cassius.lds` 打架。

fn main() {
    println!("cargo:rerun-if-changed=cassius.lds");
    println!("cargo:rerun-if-changed=src/start.S");
    println!("cargo:rustc-link-arg=-Tcassius.lds");
    println!("cargo:rustc-link-arg=--no-relax");
}
