// SPDX-License-Identifier: Apache-2.0
//! apollo-rs - run the Apollo-RS host.

use apollo_host::{Config, Host};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let mut config = Config::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                i += 1;
                config.host_name = args.get(i).cloned().unwrap_or_default();
            }
            "--pin" => {
                i += 1;
                config.pin = args.get(i).cloned().unwrap_or_default();
            }
            "--bind" => {
                i += 1;
                config.bind = args.get(i).cloned().unwrap_or_default();
            }
            "--local-ip" => {
                i += 1;
                config.local_ip = args.get(i).cloned().unwrap_or_default();
            }
            "--http-port" => {
                i += 1;
                config.http_port = parse_port(&args, i, config.http_port);
            }
            "--https-port" => {
                i += 1;
                config.https_port = parse_port(&args, i, config.https_port);
            }
            "--rtsp-port" => {
                i += 1;
                config.rtsp_port = parse_port(&args, i, config.rtsp_port);
            }
            "--max-video-packet" => {
                i += 1;
                config.max_video_packet = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(config.max_video_packet);
            }
            "--video-send-buffer-kb" => {
                i += 1;
                config.video_send_buffer_kb = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(config.video_send_buffer_kb);
            }
            "--vrr-low-latency" => {
                config.vrr_low_latency = true;
            }
            "--hdr-dynamic-backend" => {
                i += 1;
                config.hdr_dynamic_backend = args.get(i).cloned().unwrap_or_else(|| config.hdr_dynamic_backend.clone());
            }
            "--help" | "-h" => {
                help();
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                help();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let gpu = apollo_host::vendor::gpu_info();
    println!("{}", apollo_host::vendor::format_matrix(&gpu));

    let host = match Host::new(config) {
        Ok(host) => host,
        Err(e) => {
            eprintln!("apollo-rs: {e}");
            std::process::exit(1);
        }
    };

    println!("Apollo-RS {}", env!("CARGO_PKG_VERSION"));
    println!("  name:  {}", host.config.host_name);
    println!(
        "  http:  http://{}:{}",
        host.config.bind, host.config.http_port
    );
    println!(
        "  https: https://{}:{} (mTLS)",
        host.config.bind, host.config.https_port
    );
    println!(
        "  rtsp:  rtsp://{}:{}",
        host.config.local_ip, host.config.rtsp_port
    );
    println!("  pin:   {} (enter this in the client)", host.config.pin);
    println!("  stop:  Ctrl-C");

    if let Err(e) = host.serve() {
        eprintln!("apollo-rs: {e}");
        std::process::exit(1);
    }
}

fn parse_port(args: &[String], index: usize, fallback: u16) -> u16 {
    args.get(index)
        .and_then(|v| v.parse().ok())
        .unwrap_or(fallback)
}

fn help() {
    println!(
        "apollo-rs - Rust GameStream host\n\
\n\
usage: apollo-rs [options]\n\
  --name <name>        hostname advertised to clients (default Apollo-RS)\n\
  --pin <4 digits>     pairing PIN (default 1234)\n\
  --bind <addr>        listen address (default 0.0.0.0)\n\
  --local-ip <addr>    address advertised in serverinfo/RTSP\n\
  --http-port <port>   default 47989\n\
  --https-port <port>  default 47984\n\
  --rtsp-port <port>   default 48010
\
  --max-video-packet <bytes>   jumbo video packet offer (0 = off)
\
  --video-send-buffer-kb <kib> video socket SO_SNDBUF (default 1024)
\
  --vrr-low-latency    1 ms present-paced polling + dedupe
\
  --hdr-dynamic-backend <auto|static|hdr10plus|nvidia_rtx>"
    );
}
