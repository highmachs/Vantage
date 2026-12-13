use std::path::{Path, PathBuf};

fn configure_windows_cmake(cfg: &mut cmake::Config) {
    if !cfg!(target_os = "windows") {
        return;
    }
    if let Some(cmake_bin) = std::env::var_os("VANTAGE_CMAKE_BIN")
        && std::env::var_os("CMAKE").is_none()
    {
        // SAFETY: build script single-threaded setup before spawning cmake
        unsafe { std::env::set_var("CMAKE", cmake_bin) };
    }
    if let Some(tool) = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "cl.exe") {
        for (k, v) in tool.get_envs() {
            cfg.env(k, v);
        }
        cfg.generator("Ninja")
            .define("CMAKE_C_COMPILER", "cl")
            .define("CMAKE_CXX_COMPILER", "cl")
            .define("CMAKE_BUILD_TYPE", "Release");
    }
}

fn emit_lib_dirs(root: &Path) {
    let mut dirs = std::collections::BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Some(ext) = p.extension().and_then(|e| e.to_str())
                    && (ext == "lib" || ext == "a")
                {
                    dirs.insert(d.clone());
                }
            }
        }
    }
    for d in dirs {
        println!("cargo:rustc-link-search=native={}", d.display());
    }
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let cpp_raw = manifest_dir.join("../../cpp").canonicalize().unwrap();
    let cpp_s = cpp_raw.to_string_lossy();
    let cpp_dir = PathBuf::from(cpp_s.strip_prefix(r"\\?\").unwrap_or(&cpp_s));

    let mut cfg = cmake::Config::new(&cpp_dir);
    configure_windows_cmake(&mut cfg);
    cfg.build_target("vdecode").no_build_target(false);
    let dst = cfg.build();

    emit_lib_dirs(&dst.join("build"));
    println!("cargo:rustc-link-lib=static=vdecode");
    if cfg!(target_os = "windows") {
        println!("cargo:rustc-link-lib=static=libsecp256k1");
    } else {
        println!("cargo:rustc-link-lib=static=secp256k1");
        println!("cargo:rustc-link-lib=stdc++");
    }

    let bridge_inc = manifest_dir.join("src");
    cxx_build::bridge("src/lib.rs")
        .file("src/bridge.cpp")
        .include(cpp_dir.join("decode/include"))
        .include(bridge_inc)
        .std("c++23")
        .compile("vantage-decode-bridge");

    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-changed=src/bridge.hpp");
    println!("cargo:rerun-if-changed=src/bridge.cpp");
    println!("cargo:rerun-if-changed=../../cpp/decode/include/vantage/decode.hpp");
    println!("cargo:rerun-if-changed=../../cpp/decode/src/decode.cpp");
}
