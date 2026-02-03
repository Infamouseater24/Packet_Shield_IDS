use clap::Parser;
use log::{info};
use tokio::signal;
use aya::{
    include_bytes_aligned,
    programs::{Xdp, XdpFlags},
    maps::perf::AsyncPerfEventArray,
    util::online_cpus,
    Bpf,
};
use bytes::BytesMut;
use std::convert::TryInto;
use std::net::Ipv4Addr;

mod ids_engine;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "eth0")]
    iface: String,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct PacketMetadata {
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    timestamp: u64,
    // Payload snippet (fixed size for simplicity)
    payload: [u8; 64], 
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let args = Args::parse();

    info!("Starting Packet Shield IDS on interface: {}", args.iface);

    // Initialize IDS Engine
    let engine = ids_engine::IdsEngine::new(vec![
        "malicious".to_string(), 
        "attack".to_string(), 
        "\x01\x02\x03".to_string()
    ]);
    info!("IDS Engine initialized with {} signatures", 3);

    // Load the eBPF program
    #[cfg(debug_assertions)]
    let mut bpf = Bpf::load(include_bytes_aligned!(concat!(env!("OUT_DIR"), "/packet_shield.o")))?;
    #[cfg(not(debug_assertions))]
    let mut bpf = Bpf::load(include_bytes_aligned!(concat!(env!("OUT_DIR"), "/packet_shield.o")))?;

    // Load the XDP program
    let program: &mut Xdp = bpf.program_mut("xdp_packet_shield").unwrap().try_into()?;
    program.load()?;
    program.attach(&args.iface, XdpFlags::default())?;

    info!("eBPF Program loaded and attached to {}", args.iface);

    // Setup logging from eBPF
    let mut events = AsyncPerfEventArray::try_from(bpf.take_map("events").unwrap())?;

    for cpu_id in online_cpus().map_err(|e| anyhow::anyhow!("Failed to get online cpus: {}", e))? {
        let mut buf = events.open(cpu_id, None)?;
        let engine = engine.clone();

        tokio::spawn(async move {
            let mut buffers = (0..10).map(|_| BytesMut::with_capacity(1024)).collect::<Vec<_>>();

            loop {
                let events = buf.read_events(&mut buffers).await.unwrap();
                for i in 0..events.read {
                    let buf = &mut buffers[i];
                    let ptr = buf.as_ptr() as *const PacketMetadata;
                    let data = unsafe { *ptr };

                    let src_addr = Ipv4Addr::from(data.src_ip.to_be());
                    let dst_addr = Ipv4Addr::from(data.dst_ip.to_be());

                    // Check for signatures in payload
                    if engine.scan(&data.payload) {
                        info!("ALARM: Malicious signature detected from {}!", src_addr);
                    }

                    info!(
                        "Packet: Protocol={} Src={}:{} Dst={}:{} Time={}",
                        data.protocol, src_addr, data.src_port.to_be(), dst_addr, data.dst_port.to_be(), data.timestamp
                    );
                }
            }
        });
    }

    info!("Waiting for Ctrl-C...");
    signal::ctrl_c().await?;
    info!("Exiting...");

    Ok(())
}
