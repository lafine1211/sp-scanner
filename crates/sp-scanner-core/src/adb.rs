//! adb でのやりとり。試験では `Shell` を差し替える。

use crate::run::run;
use crate::{CheckError, Result};
use std::time::Duration;

/// 端末の上でコマンドを動かす口。試験用の偽物と、本物の adb がある。
pub trait Shell {
    fn shell(&self, command: &str, timeout_secs: u64) -> String;

    /// 端末のファイルを流して、ホストの側で SHA-256 を計算する(端末に sha256sum がないとき用。
    /// 端末には何も書かない)。できなければ None。
    fn sha256_stream(&self, _path: &str, _timeout_secs: u64) -> Option<String> {
        None
    }
}

pub struct Adb {
    pub serial: String,
}

impl Shell for Adb {
    fn shell(&self, command: &str, timeout_secs: u64) -> String {
        run(&["adb", "-s", &self.serial, "shell", command], Duration::from_secs(timeout_secs), None)
            .map(|o| o.stdout)
            .unwrap_or_default()
    }

    fn sha256_stream(&self, path: &str, timeout_secs: u64) -> Option<String> {
        self.sha256_via_cat(path, timeout_secs)
    }
}

impl Adb {
    fn sha256_via_cat(&self, path: &str, timeout_secs: u64) -> Option<String> {
        use std::io::Read;
        use std::process::{Command, Stdio};
        let mut child = Command::new("adb")
            .args(["-s", &self.serial, "exec-out", "cat", path])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut out = child.stdout.take()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
        let mut h = crate::sha256::Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        let ok = loop {
            if std::time::Instant::now() >= deadline {
                break false;
            }
            match out.read(&mut buf) {
                Ok(0) => break true,
                Ok(n) => {
                    h.update(&buf[..n]);
                    total += n as u64;
                }
                Err(_) => break false,
            }
        };
        if !ok {
            let _ = child.kill();
        }
        let status = child.wait().ok()?;
        // 読めなかったファイルは、adb が失敗で終わるか、何も流れてこない
        (ok && status.success() && total > 0).then(|| h.finish_hex())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    pub serial: String,
    pub state: String,
    pub model: String,
}

/// USB でつないだ端末(ネット越しの adb は使わない)。
pub fn list_devices() -> Result<Vec<DeviceEntry>> {
    let _ = run(&["adb", "start-server"], Duration::from_secs(30), None)?;
    let out = run(&["adb", "devices", "-l"], Duration::from_secs(15), None)?;
    Ok(parse_devices(&out.stdout))
}

pub fn parse_devices(out: &str) -> Vec<DeviceEntry> {
    out.lines()
        .skip(1)
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?;
            let state = parts.next()?;
            if serial.contains(':') {
                return None;
            }
            let model = parts
                .find_map(|x| x.strip_prefix("model:"))
                .unwrap_or("")
                .replace('_', " ");
            Some(DeviceEntry { serial: serial.into(), state: state.into(), model })
        })
        .collect()
}

/// 画面の上の帯に出す、Android の状態。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceState {
    None,
    Unauthorized,
    Ready { serial: String, model: String },
    Many,
}

pub fn device_state() -> DeviceState {
    let devs = list_devices().unwrap_or_default();
    state_of(&devs)
}

pub fn state_of(devs: &[DeviceEntry]) -> DeviceState {
    let ready: Vec<_> = devs.iter().filter(|d| d.state == "device").collect();
    match ready.len() {
        0 if devs.iter().any(|d| d.state == "unauthorized") => DeviceState::Unauthorized,
        0 => DeviceState::None,
        1 => DeviceState::Ready { serial: ready[0].serial.clone(), model: ready[0].model.clone() },
        _ => DeviceState::Many,
    }
}

/// 調べる 1 台を選ぶ。承認待ちなら、承認を求める。
pub fn pick_device() -> Result<Adb> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut devs = list_devices()?;
    while devs.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        devs = list_devices()?;
    }
    match state_of(&devs) {
        DeviceState::Ready { serial, .. } => Ok(Adb { serial }),
        DeviceState::Unauthorized => Err(CheckError::new("unauthorized", "")),
        DeviceState::Many => Err(CheckError::new("many_devices", "")),
        DeviceState::None if devs.is_empty() => Err(CheckError::new("no_device", "")),
        DeviceState::None => Err(CheckError::new(
            "not_ready",
            devs.iter().map(|d| d.state.as_str()).collect::<Vec<_>>().join(","),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_skip_network_and_read_model() {
        let out = "List of devices attached\n\
                   0123456789ABCDEF        device usb:1-1.2 product:A001 model:A001_Pro device:a001 transport_id:1\n\
                   192.168.1.5:5555       device product:x model:Y\n\
                   ABC unauthorized usb:1-1.3 transport_id:2\n";
        let d = parse_devices(out);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].model, "A001 Pro");
        assert_eq!(state_of(&d), DeviceState::Ready { serial: "0123456789ABCDEF".into(), model: "A001 Pro".into() });
        assert_eq!(state_of(&d[1..]), DeviceState::Unauthorized);
        assert_eq!(state_of(&[]), DeviceState::None);
    }
}
