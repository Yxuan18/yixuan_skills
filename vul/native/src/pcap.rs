use crate::util::sha256_file;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Init,
    ClassicRec,
    PcapngBlock,
    PcapngShb,
    Stop,
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

struct PcapCounter {
    state: State,
    buf: Vec<u8>,
    need: usize,
    endian: Endian,
    skip: u64,
    packets: u64,
    parsed: bool,
}

impl PcapCounter {
    fn new() -> Self {
        Self {
            state: State::Init,
            buf: Vec::new(),
            need: 24,
            endian: Endian::Little,
            skip: 0,
            packets: 0,
            parsed: false,
        }
    }

    fn u32_at(&self, bytes: &[u8], off: usize) -> u32 {
        let b = [
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
        ];
        match self.endian {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        }
    }

    fn feed(&mut self, data: &[u8]) {
        let mut i = 0usize;
        let n = data.len();
        while i < n && self.state != State::Stop {
            if self.skip > 0 {
                let k = (self.skip as usize).min(n - i);
                self.skip -= k as u64;
                i += k;
                continue;
            }
            if self.buf.len() < self.need {
                let take = (self.need - self.buf.len()).min(n - i);
                self.buf.extend_from_slice(&data[i..i + take]);
                i += take;
                if self.buf.len() < self.need {
                    break;
                }
            }
            if !self.consume_header() {
                self.state = State::Stop;
                self.buf.clear();
                return;
            }
        }
    }

    fn consume_header(&mut self) -> bool {
        match self.state {
            State::Init => {
                if self.buf.len() < 24 {
                    return false;
                }
                let magic = &self.buf[..4];
                if magic == [0xd4, 0xc3, 0xb2, 0xa1] || magic == [0x4d, 0x3c, 0xb2, 0xa1] {
                    self.endian = Endian::Little;
                    self.parsed = true;
                    self.state = State::ClassicRec;
                    self.need = 16;
                    self.buf.clear();
                    return true;
                }
                if magic == [0xa1, 0xb2, 0xc3, 0xd4] || magic == [0xa1, 0xb2, 0x3c, 0x4d] {
                    self.endian = Endian::Big;
                    self.parsed = true;
                    self.state = State::ClassicRec;
                    self.need = 16;
                    self.buf.clear();
                    return true;
                }
                if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
                    let bom = &self.buf[8..12];
                    if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                        self.endian = Endian::Little;
                    } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                        self.endian = Endian::Big;
                    } else {
                        return false;
                    }
                    let total = self.u32_at(&self.buf, 4);
                    if total < 12 || total % 4 != 0 {
                        return false;
                    }
                    self.parsed = true;
                    self.skip = total.saturating_sub(24) as u64;
                    self.state = State::PcapngBlock;
                    self.need = 8;
                    self.buf.clear();
                    return true;
                }
                false
            }
            State::ClassicRec => {
                if self.buf.len() < 16 {
                    return false;
                }
                let incl = self.u32_at(&self.buf, 8);
                if incl > (1u32 << 31) {
                    return false;
                }
                self.packets += 1;
                self.skip = incl as u64;
                self.need = 16;
                self.buf.clear();
                true
            }
            State::PcapngBlock => {
                if self.buf.len() < 8 {
                    return false;
                }
                let btype = self.u32_at(&self.buf, 0);
                let blen = self.u32_at(&self.buf, 4);
                if btype == 0x0A0D0D0A {
                    self.state = State::PcapngShb;
                    self.need = 12;
                    return true;
                }
                if blen < 12 || blen % 4 != 0 {
                    return false;
                }
                if btype == 6 || btype == 3 {
                    self.packets += 1;
                }
                self.skip = (blen - 8) as u64;
                self.need = 8;
                self.buf.clear();
                true
            }
            State::PcapngShb => {
                if self.buf.len() < 12 {
                    return false;
                }
                let bom = &self.buf[8..12];
                if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                    self.endian = Endian::Little;
                } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                    self.endian = Endian::Big;
                } else {
                    return false;
                }
                let blen = self.u32_at(&self.buf, 4);
                if blen < 12 || blen % 4 != 0 {
                    return false;
                }
                self.skip = (blen - 12) as u64;
                self.state = State::PcapngBlock;
                self.need = 8;
                self.buf.clear();
                true
            }
            State::Stop => false,
        }
    }
}

#[derive(Serialize)]
pub struct ProbeResult {
    pub sha256: String,
    pub packets: Option<u64>,
    pub contains: Map<String, Value>,
}

pub fn pcap_probe(path: &Path, needles: &[String]) -> Option<ProbeResult> {
    let mut scans: Vec<(String, Vec<u8>, bool, Vec<u8>)> = Vec::new();
    for orig in needles {
        scans.push((orig.clone(), orig.as_bytes().to_vec(), false, Vec::new()));
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut counter = PcapCounter::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let n = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return None,
        };
        let data = &chunk[..n];
        hasher.update(data);
        counter.feed(data);
        for item in scans.iter_mut() {
            let raw = &item.1;
            if item.2 || raw.is_empty() {
                continue;
            }
            let mut buf = Vec::with_capacity(item.3.len() + data.len());
            buf.extend_from_slice(&item.3);
            buf.extend_from_slice(data);
            if memchr::memmem::find(&buf, raw).is_some() {
                item.2 = true;
                item.3.clear();
            } else {
                let ov = raw.len() - 1;
                if ov > 0 && buf.len() >= ov {
                    item.3 = buf[buf.len() - ov..].to_vec();
                } else {
                    item.3.clear();
                }
            }
        }
    }
    let mut contains = Map::new();
    for (orig, _, found, _) in scans {
        contains.insert(orig, Value::Bool(found));
    }
    Some(ProbeResult {
        sha256: crate::util::hex_lower(&hasher.finalize()),
        packets: if counter.parsed {
            Some(counter.packets)
        } else {
            None
        },
        contains,
    })
}

pub fn pcap_contains(path: &Path, needle: &str) -> bool {
    let raw = needle.as_bytes();
    if raw.is_empty() {
        return false;
    }
    let overlap = raw.len() - 1;
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut chunk = vec![0u8; 1 << 20];
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let n = match file.read(&mut chunk) {
            Ok(0) => return false,
            Ok(n) => n,
            Err(_) => return false,
        };
        let data = &chunk[..n];
        let mut buf = Vec::with_capacity(tail.len() + data.len());
        buf.extend_from_slice(&tail);
        buf.extend_from_slice(data);
        if memchr::memmem::find(&buf, raw).is_some() {
            return true;
        }
        if overlap > 0 && buf.len() >= overlap {
            tail = buf[buf.len() - overlap..].to_vec();
        } else {
            tail.clear();
        }
    }
}

pub fn pcap_packets(path: &Path) -> Option<u64> {
    if let Ok(out) = Command::new("capinfos").arg("-c").arg(path).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(rest) = line.split("Number of packets:").nth(1) {
                    if let Ok(n) = rest.trim().parse::<u64>() {
                        return Some(n);
                    }
                }
            }
        }
    }
    if let Ok(out) = Command::new("tshark")
        .arg("-r")
        .arg(path)
        .arg("-T")
        .arg("fields")
        .arg("-e")
        .arg("frame.number")
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return Some(text.lines().filter(|l| !l.trim().is_empty()).count() as u64);
        }
    }
    pcap_probe(path, &[]).and_then(|r| r.packets)
}

pub fn run_pcap_probe_cli(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let path = Path::new(&args[1]);
    let needles = args[2..].to_vec();
    match pcap_probe(path, &needles) {
        None => 1,
        Some(res) => {
            println!("{}", serde_json::to_string(&res).unwrap_or_default());
            0
        }
    }
}

pub fn run_sha256_cli(args: &[String]) -> i32 {
    if args.len() != 2 {
        return 2;
    }
    match sha256_file(Path::new(&args[1])) {
        Ok(h) => {
            println!("{}", h);
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

pub fn run_pcap_packets_cli(args: &[String]) -> i32 {
    if args.len() != 2 {
        return 2;
    }
    match pcap_packets(Path::new(&args[1])) {
        Some(n) => {
            println!("{}", n);
            0
        }
        None => 1,
    }
}

pub fn run_pcap_contains_cli(args: &[String]) -> i32 {
    if args.len() != 3 {
        return 2;
    }
    if pcap_contains(Path::new(&args[1]), &args[2]) {
        0
    } else {
        1
    }
}

#[allow(dead_code)]
pub fn sha256_path(path: &Path) -> io::Result<String> {
    sha256_file(path)
}
