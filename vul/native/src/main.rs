mod clean;
mod config;
mod gate;
mod guard;
mod pcap;
mod preflight;
mod repro;
mod status;
mod util;

use std::env;
use std::process::exit;

fn usage() -> i32 {
    eprintln!(
        "usage: vul-native <guard|config|pcap-probe|pcap-packets|pcap-contains|sha256|gate|status|clean-delivery|preflight|repro-verify> ..."
    );
    2
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        None => usage(),
        Some("-h") | Some("--help") => {
            usage();
            0
        }
        Some("guard") => guard::run(),
        Some("config") => config::run_config_cli(&args[1..]),
        Some("pcap-probe") => pcap::run_pcap_probe_cli(&args),
        Some("pcap-packets") => pcap::run_pcap_packets_cli(&args),
        Some("pcap-contains") => pcap::run_pcap_contains_cli(&args),
        Some("sha256") => pcap::run_sha256_cli(&args),
        Some("gate") => gate::run_gate_cli(&args[1..]),
        Some("status") => status::run_status_cli(&args[1..]),
        Some("clean-delivery") => clean::run_clean_cli(&args[1..]),
        Some("preflight") => preflight::run_preflight_cli(&args[1..]),
        Some("repro-verify") => repro::run_repro_cli(&args[1..]),
        Some(_) => usage(),
    };
    exit(code);
}
