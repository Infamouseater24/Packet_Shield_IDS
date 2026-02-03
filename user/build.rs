use std::process::Command;
use std::env;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=../ebpf/main.c");

    let out_dir = env::var("OUT_DIR").unwrap();
    let out_path = Path::new(&out_dir).join("packet_shield.o");
    let src_path = Path::new("..").join("ebpf").join("main.c");

    // Try to compile with clang
    // Note: This requires clang to be installed and support -target bpf
    let status = Command::new("clang")
        .arg("-O2")
        .arg("-target")
        .arg("bpf")
        .arg("-c")
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .status();

    match status {
        Ok(s) => {
            if !s.success() {
                println!("cargo:warning=Failed to compile eBPF program. Ensure clang is installed and supports -target bpf.");
            }
        },
        Err(_) => {
            println!("cargo:warning=clang not found. Skipping eBPF compilation. You may need to compile manually.");
        }
    }
}
