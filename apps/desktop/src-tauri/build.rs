#![allow(clippy::disallowed_methods)]

fn main() {
    #[cfg(windows)]
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        println!("cargo:rustc-link-search=native={out_dir}");
    }
    println!("cargo:rerun-if-changed=icons/icon.ico");
    println!("cargo:rerun-if-changed=icons/icon.png");
    tauri_build::build();
}
