# Packet Shield IDS

A high-performance Intrusion Detection System (IDS) utilizing **eBPF (XDP)** for kernel-level packet inspection and **Rust** for user-space deep analysis.

## Features

- **Zero-Copy Inspection**: Analyzing packets directly in the XDP hooks.
- **DDOS Mitigation**: Automatic dropping of IPs exceeding 1000 pps (packets per second) rate limits.
- **Signature Matching**: Aho-Corasick algorithm for multi-pattern payload scanning in user space.
- **Async Logging**: High-performance logging using eBPF PerfEventArray.

## Prerequisites

- **Rust**: nightly (required for some aya features) or stable (check aya docs).
- **Clang**: Required for compiling eBPF C code (`-target bpf`).
- **Linux Kernel**: 5.7+ recommended for full BTF/XDP support.
- **Dependencies**: `libelf`, `zlib` (often needed for BPF tools).

## Project Structure

- `ebpf/`: Contains the C source code for the XDP program.
- `user/`: The Rust user-space application that loads the eBPF program and processes logs.

## Building

1.  **Compile eBPF**:
    The build script in `user/build.rs` attempts to compile `ebpf/main.c` using `clang`.
    Ensure `clang` is in your PATH.

2.  **Build Rust App**:
    ```bash
    cargo build --release
    ```

## Running

**Note**: eBPF programs require `root` privileges (sudo).

```bash
sudo ./target/release/packet-shield --iface <YOUR_INTERFACE>
```

Example:

```bash
sudo ./target/release/packet-shield --iface eth0
```

## Architecture

1.  **XDP Hook**: Intercepts packets at the driver level.
2.  **Rate Limiter**: Checks a BPF Hash Map to count packets per Source IP. Drops if > 1000.
3.  **Perf Event**: Sends packet metadata (and snippets) to user space via a ring buffer.
4.  **User Space**: Rust application reads the ring buffer.
5.  **IDS Engine**: Runs Aho-Corasick on the packet payload to detect signatures like "malicious".
