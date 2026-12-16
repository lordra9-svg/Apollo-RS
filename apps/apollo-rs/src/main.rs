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
                config.host_name = argument(&args, i, "--name");
            }
            "--pin" => {
                i += 1;
                config.pin = argument(&args, i, "--pin");
            }
            "--bind" => {
                i += 1;
                config.bind = argument(&args, i, "--bind");
            }
            "--local-ip" => {
                i += 1;
                config.local_ip = argument(&args, i, "--local-ip");
            }
            "--external-ip" => {
                i += 1;
                config.external_ip = argument(&args, i, "--external-ip");
            }
            "--identity-dir" => {
                i += 1;
                config.identity_dir = Some(argument(&args, i, "--identity-dir"));
            }
            "--http-port" => {
                i += 1;
                config.http_port = numeric(&args, i, "--http-port");
            }
            "--https-port" => {
                i += 1;
                config.https_port = numeric(&args, i, "--https-port");
            }
            "--rtsp-port" => {
                i += 1;
                config.rtsp_port = numeric(&args, i, "--rtsp-port");
            }
            "--max-video-packet" => {
                i += 1;
                config.max_video_packet = numeric(&args, i, "--max-video-packet");
            }
            "--video-send-buffer-kb" => {
                i += 1;
                config.video_send_buffer_kb = numeric(&args, i, "--video-send-buffer-kb");
            }
            "--vrr-low-latency" => {
                config.vrr_low_latency = true;
            }
            "--vrr-frame-dedupe" => {
                config.vrr_frame_dedupe = true;
            }
            "--disable-pairing" => {
                config.enable_pairing = false;
            }
            "--hdr-dynamic-backend" => {
                i += 1;
                config.hdr_dynamic_backend = argument(&args, i, "--hdr-dynamic-backend");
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

/// The value after an option. A missing operand is an error, not an empty default, and it
/// must not consume the following option.
fn argument(args: &[String], index: usize, name: &str) -> String {
    match args.get(index) {
        Some(value) if !value.starts_with("--") => value.clone(),
        _ => {
            eprintln!("apollo-rs: {name} needs a value");
            std::process::exit(2);
        }
    }
}

/// A numeric operand: malformed or out-of-range values are argument errors, not defaults.
fn numeric<T>(args: &[String], index: usize, name: &str) -> T
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let value = argument(args, index, name);
    match value.parse() {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("apollo-rs: invalid {name} value {value:?}: {error}");
            std::process::exit(2);
        }
    }
}

const HELP: &str = "\
apollo-rs - Rust GameStream host

usage: apollo-rs [options]
  --name <name>        hostname advertised to clients (default Apollo-RS)
  --pin <4 digits>     pairing PIN (default 1234)
  --bind <addr>        listen address (default 0.0.0.0)
  --local-ip <addr>    address advertised in serverinfo/RTSP
  --external-ip <addr> public address advertised as ExternalIP (optional)
  --identity-dir <dir> persist host cert.pem/key.pem across restarts
  --http-port <port>   default 47989
  --https-port <port>  default 47984
  --rtsp-port <port>   default 48010
  --max-video-packet <bytes>   jumbo video packet offer (0 = off)
  --video-send-buffer-kb <kib> video socket SO_SNDBUF (default 1024)
  --vrr-low-latency    1 ms present-paced polling
  --vrr-frame-dedupe   hold an unchanged framebuffer up to 50 ms (opt-in)
  --disable-pairing    reject new /pair requests (403)
  --hdr-dynamic-backend <auto|static|hdr10plus|nvidia_rtx>
";

fn help() {
    print!("{HELP}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_lists_every_parsed_option() {
        for option in [
            "--name",
            "--pin",
            "--bind",
            "--local-ip",
            "--external-ip",
            "--identity-dir",
            "--http-port",
            "--https-port",
            "--rtsp-port",
            "--max-video-packet",
            "--video-send-buffer-kb",
            "--vrr-low-latency",
            "--vrr-frame-dedupe",
            "--disable-pairing",
            "--hdr-dynamic-backend",
        ] {
            assert!(HELP.contains(option), "help is missing {option}");
        }
    }
}
