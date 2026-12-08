//! ClamAV:Android 向けの定義を作り、それだけで調べる。
//!
//! microSD の寿命を縮めないよう、大きなものは microSD に書かない。
//! - 定義を作るときは、ClamAV の定義のファイル(512 バイトの頭と gzip の tar)をそのまま読み、
//!   Android 向けの行だけを書く(約 1 MB)。
//! - 調べるときは、端末のファイルを `adb exec-out cat` で ClamAV に直接流す。ClamAV が中身を
//!   展開する作業の置き場所は、メモリの上の /tmp にする。

use crate::run::run;
use crate::{CheckError, Result};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const CLAMAV_DB: &str = "/var/lib/clamav";
const KINDS: &[&str] = &["hdb", "hsb", "ldb", "ndb"];
/// ClamAV が中身を展開する置き場所(メモリの上)。ファイルごとに、この下に専用の場所を作って消す。
pub const SCAN_TEMP: &str = "/tmp";
/// ClamAV が 1 つのファイルから展開して調べる量の上限(メモリの上に置くので、小さく抑える)。
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// いま使えるメモリ(/proc/meminfo の MemAvailable)。読めなければ None。
pub fn mem_available() -> Option<u64> {
    let s = fs::read_to_string("/proc/meminfo").ok()?;
    let line = s.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// その大きさのファイルを ClamAV に流しても、メモリが足りるか。流れてきた中身と、展開した中身と、
/// ClamAV 自身(約 30 MB)と、本体のほかのアプリのための余り(40 MB)が入るか。
pub fn stream_fits(size: u64, available: Option<u64>) -> bool {
    match available {
        Some(a) => size + size.min(MAX_SCAN_BYTES) + 70 * 1024 * 1024 <= a,
        None => false,
    }
}

/// ClamAV の一時ファイルの置き場所。終わったら、止められても、中身ごと消す。
struct ScanTemp(PathBuf);
impl Drop for ScanTemp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 名前が Android 向けの定義(ClamAV の命名の決まりで Andr. か Android. で始まる)。
fn android_name(name: &str) -> bool {
    name.starts_with("Andr.") || name.starts_with("Android.")
}

/// 定義の 1 行から、定義の名前を取り出す。hdb/hsb は「ハッシュ:大きさ:名前」、ldb は「名前;…」、ndb は「名前:…」。
fn sig_name<'a>(kind: &str, line: &'a str) -> &'a str {
    match kind {
        "hdb" | "hsb" => line.split(':').nth(2).unwrap_or(""),
        "ldb" => line.split(';').next().unwrap_or(""),
        _ => line.split(':').next().unwrap_or(""),
    }
}

fn io_err(e: std::io::Error) -> CheckError {
    CheckError::new("read_failed", e.to_string())
}

/// tar の中のファイルを順に読み、`want(名前)` が種類を返したものだけ `f(種類, 中身)` に渡す。
fn read_tar(mut r: impl Read, mut f: impl FnMut(&str, &[u8])) -> Result<()> {
    let mut header = [0u8; 512];
    loop {
        if r.read_exact(&mut header).is_err() {
            return Ok(());
        }
        if header.iter().all(|&b| b == 0) {
            return Ok(());
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]).into_owned();
        let size_s = String::from_utf8_lossy(&header[124..136]);
        let size = u64::from_str_radix(size_s.trim_matches(|c: char| c == '\0' || c == ' '), 8).unwrap_or(0);
        let padded = size.div_ceil(512) * 512;
        let kind = name.rsplit('.').next().unwrap_or("");
        if KINDS.contains(&kind) {
            let mut buf = vec![0u8; size as usize];
            r.read_exact(&mut buf).map_err(io_err)?;
            f(kind, &buf);
            std::io::copy(&mut (&mut r).take(padded - size), &mut std::io::sink()).map_err(io_err)?;
        } else {
            std::io::copy(&mut (&mut r).take(padded), &mut std::io::sink()).map_err(io_err)?;
        }
    }
}

/// ClamAV の定義のファイル(.cvd は gzip、.cld はそのままの tar)から、Android 向けの行を集める。
fn collect_from(path: &Path, lines: &mut [Vec<String>]) -> Result<()> {
    let mut file = fs::File::open(path).map_err(io_err)?;
    let mut head = [0u8; 512];
    file.read_exact(&mut head).map_err(io_err)?;
    let mut magic = [0u8; 2];
    let mut rest = BufReader::new(file);
    rest.read_exact(&mut magic).map_err(io_err)?;
    let body = std::io::Cursor::new(magic).chain(rest);
    let mut take = |kind: &str, data: &[u8]| {
        let i = KINDS.iter().position(|k| *k == kind).expect("kind");
        for line in String::from_utf8_lossy(data).lines() {
            if android_name(sig_name(kind, line)) {
                lines[i].push(line.to_string());
            }
        }
    };
    if magic == [0x1f, 0x8b] {
        read_tar(flate2::read::GzDecoder::new(body), &mut take)
    } else {
        read_tar(body, &mut take)
    }
}

/// ClamAV の定義(main と daily)から、名前が Android 向けの定義だけを抜き出して `out` に書く。件数を返す。
pub fn build_db(out: &Path) -> Result<u64> {
    let mut lines: Vec<Vec<String>> = vec![Vec::new(); KINDS.len()];
    for cvd in ["main", "daily"] {
        let src = ["cld", "cvd"]
            .iter()
            .map(|e| PathBuf::from(format!("{CLAMAV_DB}/{cvd}.{e}")))
            .find(|p| p.exists())
            .ok_or_else(|| CheckError::new("no_clamav_db", cvd))?;
        collect_from(&src, &mut lines)?;
    }
    fs::create_dir_all(out).map_err(|e| CheckError::new("write_failed", e.to_string()))?;
    let mut total = 0;
    for (i, kind) in KINDS.iter().enumerate() {
        let tmp = out.join(format!(".android.{kind}.tmp"));
        let mut f = std::io::BufWriter::new(fs::File::create(&tmp).map_err(|e| CheckError::new("write_failed", e.to_string()))?);
        for l in &lines[i] {
            writeln!(f, "{l}").map_err(|e| CheckError::new("write_failed", e.to_string()))?;
        }
        f.flush().map_err(|e| CheckError::new("write_failed", e.to_string()))?;
        drop(f);
        fs::rename(&tmp, out.join(format!("android.{kind}"))).map_err(|e| CheckError::new("write_failed", e.to_string()))?;
        total += lines[i].len() as u64;
    }
    Ok(total)
}

/// ClamAV の定義のファイル(main と daily)の作られた日と版。512 バイトの頭の
/// 「ClamAV-VDB:日付:版:件数:…」から読む。
pub fn clamav_versions() -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for cvd in ["main", "daily"] {
        for ext in ["cld", "cvd"] {
            let Ok(mut f) = fs::File::open(format!("{CLAMAV_DB}/{cvd}.{ext}")) else { continue };
            let mut head = [0u8; 512];
            if f.read_exact(&mut head).is_ok() {
                let h = String::from_utf8_lossy(&head);
                let parts: Vec<&str> = h.trim_end_matches(['\0', ' ']).split(':').collect();
                if parts.len() > 2 && parts[0] == "ClamAV-VDB" {
                    v.push((cvd.to_string(), parts[1].trim().to_string(), parts[2].trim().to_string()));
                }
            }
            break;
        }
    }
    v
}

pub fn db_signatures(db: &Path) -> u64 {
    KINDS
        .iter()
        .filter_map(|k| fs::File::open(db.join(format!("android.{k}"))).ok())
        .map(|f| BufReader::new(f).lines().count() as u64)
        .sum()
}

/// ファイル全体の MD5 の定義(hdb と hsb のうち MD5 のもの)。キーは MD5、値は (大きさ、名前)。
/// 大きさが「*」の定義は大きさを問わない(None)。
pub struct HashDb(HashMap<String, Vec<(Option<u64>, String)>>);

impl HashDb {
    pub fn load(db: &Path) -> HashDb {
        let mut m: HashMap<String, Vec<(Option<u64>, String)>> = HashMap::new();
        for kind in ["hdb", "hsb"] {
            let Ok(f) = fs::File::open(db.join(format!("android.{kind}"))) else { continue };
            for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
                let mut it = line.split(':');
                let (Some(hash), Some(size), Some(name)) = (it.next(), it.next(), it.next()) else { continue };
                if hash.len() != 32 {
                    continue;
                }
                m.entry(hash.to_ascii_lowercase()).or_default().push((size.parse().ok(), name.to_string()));
            }
        }
        HashDb(m)
    }

    pub fn lookup(&self, md5: &str, size: u64) -> Option<&str> {
        self.0
            .get(&md5.to_ascii_lowercase())?
            .iter()
            .find(|(s, _)| s.is_none_or(|s| s == size))
            .map(|(_, n)| n.as_str())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// 端末のファイルを `adb exec-out cat` で ClamAV に流して調べる。当たった定義の名前を返す。
/// microSD には書かない(ClamAV の作業の置き場所はメモリの上の /tmp)。
pub fn scan_stream(db: &Path, serial: &str, remote: &str, timeout: Duration) -> Result<Vec<String>> {
    let mut src = Command::new("adb")
        .args(["-s", serial, "exec-out", "cat", remote])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CheckError::new("missing_tool", format!("adb: {e}")))?;
    let pipe = src.stdout.take().expect("piped");
    let db_s = db.to_string_lossy().into_owned();
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = ScanTemp(PathBuf::from(SCAN_TEMP).join(format!("droid-check-{}-{n}", std::process::id())));
    fs::create_dir_all(&tmp.0).map_err(|e| CheckError::new("write_failed", e.to_string()))?;
    let temp = format!("--tempdir={}", tmp.0.display());
    let max_scan = format!("--max-scansize={}M", MAX_SCAN_BYTES / 1_048_576);
    let clam = Command::new("clamscan")
        .args([
            "--no-summary",
            "--infected",
            "--stdout",
            "--leave-temps=no",
            &temp,
            "-d",
            &db_s,
            "--max-filesize=64M",
            &max_scan,
            "-",
        ])
        .stdin(Stdio::from(pipe))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CheckError::new("missing_tool", format!("clamscan: {e}")))?;
    let deadline = std::time::Instant::now() + timeout;
    let mut clam = clam;
    loop {
        match clam.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = clam.kill();
                let _ = src.kill();
                let _ = clam.wait();
                let _ = src.wait();
                return Err(CheckError::new("timeout", remote.to_string()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(CheckError::new("command_failed", e.to_string())),
        }
    }
    let _ = src.wait();
    let mut out = String::new();
    if let Some(mut o) = clam.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    let status = clam.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
    if status != 0 && status != 1 {
        let mut err = String::new();
        if let Some(mut e) = clam.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        return Err(CheckError::new("clamscan_failed", err.trim().chars().take(300).collect::<String>()));
    }
    Ok(parse_clamscan(&out).into_iter().map(|(_, s)| s).collect())
}

pub fn parse_clamscan(out: &str) -> Vec<(PathBuf, String)> {
    out.lines()
        .filter_map(|l| {
            let l = l.strip_suffix(" FOUND")?;
            let (file, sig) = l.rsplit_once(": ")?;
            Some((PathBuf::from(file), sig.to_string()))
        })
        .collect()
}

/// ClamAV の定義を更新する(sudo freshclam)。`password` が None なら、パスワードなし(sudo -n)で試す。
/// パスワードが要るときは `need_password`、違ったときは `bad_password` を返す。
/// パスワードは sudo の標準入力にだけ渡し、ファイルにもコマンドの引数にも出さない。
pub fn update_clamav(password: Option<&str>) -> Result<()> {
    let mut cmd = Command::new("sudo");
    match password {
        None => cmd.args(["-n", "freshclam", "--stdout", "--quiet"]),
        Some(_) => cmd.args(["-S", "-p", "", "freshclam", "--stdout", "--quiet"]),
    };
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CheckError::new("missing_tool", format!("sudo: {e}")))?;
    if let (Some(pw), Some(mut stdin)) = (password, child.stdin.take()) {
        let mut line = Vec::with_capacity(pw.len() + 1);
        line.extend_from_slice(pw.as_bytes());
        line.push(b'\n');
        let _ = stdin.write_all(&line);
        line.iter_mut().for_each(|b| *b = 0);
    }
    let out = child.wait_with_output().map_err(|e| CheckError::new("command_failed", e.to_string()))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
    if password.is_none() && (err.contains("password is required") || err.contains("a password")) {
        return Err(CheckError::new("need_password", ""));
    }
    if err.contains("incorrect password") || err.contains("Sorry, try again") || err.contains("no password was provided") {
        return Err(CheckError::new("bad_password", ""));
    }
    Err(CheckError::new("freshclam_failed", err.trim().chars().take(300).collect::<String>()))
}

/// ClamAV が使えるか(画面に出す前の確かめ)。
pub fn clamscan_available() -> bool {
    run(&["clamscan", "--version"], Duration::from_secs(10), None).map(|o| o.status == 0).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_by_kind() {
        assert_eq!(sig_name("hdb", "abc:123:Andr.Trojan.X-1"), "Andr.Trojan.X-1");
        assert_eq!(sig_name("ldb", "Android.Malware.Y-2;Engine:51-255,Target:0;0;aa"), "Android.Malware.Y-2");
        assert_eq!(sig_name("ndb", "Win.Trojan.Z:0:*:aabb"), "Win.Trojan.Z");
        assert!(android_name("Andr.Trojan.X-1"));
        assert!(!android_name("Win.Trojan.Z"));
    }

    #[test]
    fn clamscan_output() {
        let out = "stdin: Andr.Trojan.Triada-1 FOUND\n";
        assert_eq!(parse_clamscan(out), vec![(PathBuf::from("stdin"), "Andr.Trojan.Triada-1".to_string())]);
    }

    fn tar_entry(name: &str, body: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:011o}\0", body.len());
        h[124..136].copy_from_slice(size.as_bytes());
        let mut v = h.to_vec();
        v.extend_from_slice(body);
        v.resize(v.len() + (512 - body.len() % 512) % 512, 0);
        v
    }

    #[test]
    fn cvd_is_read_without_unpacking() {
        let mut tar = tar_entry("main.info", b"x");
        tar.extend(tar_entry("main.hdb", b"aa:1:Andr.A-1\nbb:2:Win.B-1\n"));
        tar.extend(tar_entry("main.ldb", b"Android.C-1;Engine;0;aa\nWin.D;x\n"));
        tar.extend([0u8; 1024]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        let mut file = vec![b' '; 512];
        file.extend(gz.finish().unwrap());
        let dir = std::env::temp_dir().join(format!("dc-cvd-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("main.cvd");
        fs::write(&p, &file).unwrap();
        let mut lines = vec![Vec::new(); KINDS.len()];
        collect_from(&p, &mut lines).unwrap();
        assert_eq!(lines[0], vec!["aa:1:Andr.A-1"]);
        assert_eq!(lines[2], vec!["Android.C-1;Engine;0;aa"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_check() {
        let mb = 1024 * 1024;
        assert!(stream_fits(10 * mb, Some(100 * mb)));
        assert!(!stream_fits(32 * mb, Some(100 * mb)));
        assert!(!stream_fits(mb, None));
    }

    #[test]
    fn hash_lookup_checks_size() {
        let dir = std::env::temp_dir().join(format!("dc-hash-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("android.hdb"), "0123456789abcdef0123456789abcdef:100:Andr.A-1\n").unwrap();
        fs::write(dir.join("android.hsb"), "ffffffffffffffffffffffffffffffff:*:Andr.B-1\n").unwrap();
        let db = HashDb::load(&dir);
        assert_eq!(db.lookup("0123456789ABCDEF0123456789ABCDEF", 100), Some("Andr.A-1"));
        assert_eq!(db.lookup("0123456789abcdef0123456789abcdef", 99), None);
        assert_eq!(db.lookup("ffffffffffffffffffffffffffffffff", 7), Some("Andr.B-1"));
        let _ = fs::remove_dir_all(&dir);
    }
}
