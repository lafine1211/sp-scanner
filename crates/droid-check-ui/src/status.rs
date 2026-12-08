//! 本体の電池と Wi-Fi の状態(上の帯の右端に出す)。

use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Wi-Fi のチップがあるか
    pub wifi_present: bool,
    /// つながっていれば、受信の強さ(0〜100)。つながっていなければ None
    pub wifi: Option<u32>,
    /// 電池の残量(%)と、充電中か
    pub battery: Option<(u32, bool)>,
}

fn read_trim(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

pub fn read() -> Status {
    let mut st = Status::default();
    if let Ok(dir) = fs::read_dir("/sys/class/power_supply") {
        for e in dir.flatten() {
            if read_trim(&e.path().join("type")).as_deref() != Some("Battery") {
                continue;
            }
            if let Some(cap) = read_trim(&e.path().join("capacity")).and_then(|c| c.parse().ok()) {
                let charging = read_trim(&e.path().join("status")).as_deref() == Some("Charging");
                st.battery = Some((cap, charging));
                break;
            }
        }
    }
    let wireless = fs::read_to_string("/proc/net/wireless").unwrap_or_default();
    if let Ok(dir) = fs::read_dir("/sys/class/net") {
        for e in dir.flatten() {
            if !e.path().join("wireless").exists() {
                continue;
            }
            st.wifi_present = true;
            if read_trim(&e.path().join("carrier")).as_deref() != Some("1") {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            st.wifi = Some(quality(&wireless, &name).unwrap_or(100));
            break;
        }
    }
    st
}

/// /proc/net/wireless の受信品質(70 が最大)を 0〜100 にする。
fn quality(wireless: &str, iface: &str) -> Option<u32> {
    wireless.lines().find_map(|l| {
        let (name, rest) = l.split_once(':')?;
        if name.trim() != iface {
            return None;
        }
        let q: f32 = rest.split_whitespace().nth(1)?.trim_end_matches('.').parse().ok()?;
        Some(((q * 100.0 / 70.0) as u32).min(100))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_from_proc() {
        let w = "Inter-| sta-|   Quality        |\n face | tus | link level noise |\n wlan0: 0000   59.  -51.  -256        0      0\n";
        assert_eq!(quality(w, "wlan0"), Some(84));
        assert_eq!(quality(w, "wlan1"), None);
    }
}
