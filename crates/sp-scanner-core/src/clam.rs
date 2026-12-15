//! ClamAV:Android 向けの定義を作り、それだけで調べる。
//!
//! 定義は 3 組に分ける(全部で約 350 万件ある ClamAV の定義は、メモリに入らないので使わない)。
//! - `android.*`:名前が Andr. か Android. で始まる定義(約 1 万 4000 件)。すべてのファイルに使う。
//! - `elf/elf.*`:名前が Unix. Linux. Multios. で始まる定義(約 4 万件)。Android 本体のネイティブ
//!   (ELF)のファイルだけに使う。APK には使わないので、APK の誤検知は増えない。
//! - `ext/*`:利用者が置いた追加の定義。何も同梱しない。`build-db` が検査して写す。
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

/// ClamAV の定義の場所。環境変数 `SP_SCANNER_CLAMAV_DB` で変えられる(Homebrew など)。
pub fn clamav_dir() -> PathBuf {
    std::env::var_os("SP_SCANNER_CLAMAV_DB").filter(|p| !p.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(CLAMAV_DB))
}
const KINDS: &[&str] = &["hdb", "hsb", "ldb", "ndb"];
/// ClamAV が中身を展開する置き場所(メモリの上)。ファイルごとに、この下に専用の場所を作って消す。
pub const SCAN_TEMP: &str = "/tmp";
/// ClamAV が 1 つのファイルから展開して調べる量の上限(メモリの上に置くので、小さく抑える)。
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// いま使えるメモリ(/proc/meminfo の MemAvailable)。読めなければ None。
pub fn mem_available() -> Option<u64> {
    // 試験用:/proc/meminfo のない環境(Mac など)で、ClamAV に流す経路を試すための上書き(バイト)
    if let Some(v) = std::env::var("SP_SCANNER_MEM_AVAILABLE").ok().and_then(|v| v.parse().ok()) {
        return Some(v);
    }
    let s = fs::read_to_string("/proc/meminfo").ok()?;
    let line = s.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

const MB: u64 = 1024 * 1024;
/// ClamAV 自身が使うメモリ(測定):Android 向けの定義だけで約 30 MB、ELF 向けを足すと約 60 MB。
pub const CLAM_BASE: u64 = 30 * MB;
pub const CLAM_ELF_EXTRA: u64 = 30 * MB;
/// 本体のほかのアプリのための余り。
pub const SPARE: u64 = 40 * MB;

/// ClamAV が定義を読んで使うメモリの見積もり。追加の定義は、ファイルの大きさの 4 倍で見積もる。
pub fn clam_footprint(elf: bool, ext_bytes: u64) -> u64 {
    CLAM_BASE + if elf { CLAM_ELF_EXTRA } else { 0 } + ext_bytes * 4
}

/// その大きさのファイルを ClamAV に流しても、メモリが足りるか。流れてきた中身と、展開した中身と、
/// ClamAV 自身(`clam_footprint`)と、本体のほかのアプリのための余り(40 MB)が入るか。
pub fn stream_fits(size: u64, available: Option<u64>, clam_bytes: u64) -> bool {
    match available {
        Some(a) => size + size.min(MAX_SCAN_BYTES) + clam_bytes + SPARE <= a,
        None => false,
    }
}

/// ClamAV に流すときに読ませる定義の組。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbPlan {
    pub dirs: Vec<PathBuf>,
    pub elf: bool,
}

/// ファイルの種類とメモリから、読ませる定義を決める。ネイティブ(ELF)のファイルには、ELF 向けの
/// 定義も読ませる。メモリが足りなければ、Android 向けの定義だけに戻す。それでも足りなければ None
/// (呼び出した側が、ハッシュの定義だけで照らす)。
pub fn plan_db(db: &Path, native: bool, size: u64, available: Option<u64>) -> Option<DbPlan> {
    let ext = db.join("ext");
    let ext_bytes = dir_bytes(&ext);
    let mut base = vec![db.to_path_buf()];
    if ext_bytes > 0 {
        base.push(ext);
    }
    if native && db.join("elf").is_dir() && dir_bytes(&db.join("elf")) > 0 {
        let mut dirs = base.clone();
        dirs.push(db.join("elf"));
        if stream_fits(size, available, clam_footprint(true, ext_bytes)) {
            return Some(DbPlan { dirs, elf: true });
        }
    }
    stream_fits(size, available, clam_footprint(false, ext_bytes)).then_some(DbPlan { dirs: base, elf: false })
}

/// バッチで調べるときに読ませる定義の組の候補(望ましい順)と、それぞれで ClamAV が使うメモリの見積もり。
/// ネイティブのファイルには ELF 向けの定義も足した組を先に。
pub fn db_choices(db: &Path, native: bool) -> Vec<(DbPlan, u64)> {
    let ext = db.join("ext");
    let ext_bytes = dir_bytes(&ext);
    let mut base = vec![db.to_path_buf()];
    if ext_bytes > 0 {
        base.push(ext);
    }
    let mut v = Vec::new();
    if native && dir_bytes(&db.join("elf")) > 0 {
        let mut dirs = base.clone();
        dirs.push(db.join("elf"));
        v.push((DbPlan { dirs, elf: true }, clam_footprint(true, ext_bytes)));
    }
    v.push((DbPlan { dirs: base, elf: false }, clam_footprint(false, ext_bytes)));
    v
}

fn dir_bytes(d: &Path) -> u64 {
    fs::read_dir(d)
        .map(|rd| rd.filter_map(|e| e.ok()?.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum())
        .unwrap_or(0)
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

/// 名前が ELF(Linux 系のネイティブ)向けの定義(Unix. Linux. Multios. で始まる)。
fn elf_name(name: &str) -> bool {
    name.starts_with("Unix.") || name.starts_with("Linux.") || name.starts_with("Multios.")
}

/// 集めた行。[Android 向け 4 種類, ELF 向け 4 種類] の順。
type Lines = Vec<Vec<String>>;

fn new_lines() -> Lines {
    vec![Vec::new(); KINDS.len() * 2]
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
    debug_assert_eq!(lines.len(), KINDS.len() * 2);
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
            let name = sig_name(kind, line);
            if android_name(name) {
                lines[i].push(line.to_string());
            } else if elf_name(name) {
                lines[KINDS.len() + i].push(line.to_string());
            }
        }
    };
    if magic == [0x1f, 0x8b] {
        read_tar(flate2::read::GzDecoder::new(body), &mut take)
    } else {
        read_tar(body, &mut take)
    }
}

/// `build-db` の結果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildStats {
    /// Android 向けの定義の件数
    pub android: u64,
    /// ELF 向けの定義の件数(Android 本体のネイティブのファイルだけに使う)
    pub elf: u64,
    /// 利用者が置いた追加の定義で、読み込めた件数
    pub ext: u64,
    /// 追加の定義で、無視したものと理由(「ファイル名: 理由」)
    pub ext_ignored: Vec<String>,
}

impl BuildStats {
    pub fn total(&self) -> u64 {
        self.android + self.elf + self.ext
    }
}

fn write_failed(e: impl ToString) -> CheckError {
    CheckError::new("write_failed", e.to_string())
}

/// 行を書く。1 行もなければ、ファイルを作らず、古いファイルを消す(ClamAV は空の定義ファイルで
/// 全体が読み込みに失敗する)。
fn write_lines(path: &Path, lines: &[String]) -> Result<()> {
    if lines.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::io::BufWriter::new(fs::File::create(&tmp).map_err(write_failed)?);
    for l in lines {
        writeln!(f, "{l}").map_err(write_failed)?;
    }
    f.flush().map_err(write_failed)?;
    drop(f);
    fs::rename(&tmp, path).map_err(write_failed)
}

/// ClamAV の定義(main と daily)から、名前が Android 向けと ELF 向けの定義だけを抜き出して `out` に書く。
/// `extra` に利用者の追加の定義のディレクトリがあれば、検査して `out/ext` に写す。
pub fn build_db(out: &Path, extra: Option<&Path>) -> Result<BuildStats> {
    let mut lines = new_lines();
    let base = clamav_dir();
    for cvd in ["main", "daily"] {
        let src = ["cld", "cvd"]
            .iter()
            .map(|e| base.join(format!("{cvd}.{e}")))
            .find(|p| p.exists())
            .ok_or_else(|| CheckError::new("no_clamav_db", cvd))?;
        collect_from(&src, &mut lines)?;
    }
    fs::create_dir_all(out.join("elf")).map_err(write_failed)?;
    let mut st = BuildStats::default();
    for (i, kind) in KINDS.iter().enumerate() {
        write_lines(&out.join(format!("android.{kind}")), &lines[i])?;
        write_lines(&out.join("elf").join(format!("elf.{kind}")), &lines[KINDS.len() + i])?;
        st.android += lines[i].len() as u64;
        st.elf += lines[KINDS.len() + i].len() as u64;
    }
    let (n, ignored) = install_extra(&out.join("ext"), extra);
    st.ext = n;
    st.ext_ignored = ignored;
    Ok(st)
}

/// 追加の定義の 1 行を調べる。壊れていれば、理由を返す。
fn check_extra_line(kind: &str, line: &str) -> std::result::Result<String, &'static str> {
    match kind {
        "hdb" | "hsb" => {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 3 || f[2].trim().is_empty() {
                return Err("「ハッシュ:大きさ:名前」になっていません");
            }
            if !matches!(f[0].len(), 32 | 40 | 64) || !f[0].bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("ハッシュが MD5/SHA1/SHA256 の 16 進ではありません");
            }
            if f[1] != "*" && f[1].parse::<u64>().is_err() {
                return Err("大きさが数でも * でもありません");
            }
            // 大きさが * の定義には、ClamAV の機能の版(FLEVEL)が要る
            if f[1] == "*" && f.len() == 3 {
                return Ok(format!("{line}:73"));
            }
            Ok(line.to_string())
        }
        "ndb" => {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 || f[0].trim().is_empty() || f[1].parse::<u32>().is_err() || f[3].is_empty() {
                return Err("「名前:対象:位置:16 進」になっていません");
            }
            Ok(line.to_string())
        }
        "ldb" => {
            let f: Vec<&str> = line.split(';').collect();
            if f.len() < 3 || f[0].trim().is_empty() {
                return Err("「名前;対象;論理式;…」になっていません");
            }
            Ok(line.to_string())
        }
        _ => Ok(line.to_string()),
    }
}

/// ClamAV に、その定義のファイル 1 つだけを読ませて、読めるか確かめる。読めなければ理由を返す。
/// clamscan がなければ None(確かめられない)。
fn clamav_rejects(file: &Path) -> Option<String> {
    let f = file.to_string_lossy().into_owned();
    // 標準入力(空)を調べさせる。YARA の読み込みの失敗は、終了コードに出ないので、出力も見る
    let o = run(&["clamscan", "--no-summary", "-d", &f, "-"], Duration::from_secs(60), None).ok()?;
    let all = format!("{}\n{}", o.stderr, o.stdout);
    let bad = |l: &&str| l.contains("LibClamAV Error") || l.contains("failed to parse or load") || l.contains("empty database") || l.starts_with("ERROR");
    if (o.status == 0 || o.status == 1) && !all.lines().any(|l| bad(&l)) {
        return Some(String::new());
    }
    let reason = all
        .lines()
        .find(|l| bad(l))
        .map(|l| l.trim().trim_start_matches("LibClamAV Error: ").trim_start_matches("LibClamAV Warning: ").to_string())
        .unwrap_or_else(|| "ClamAV が読めませんでした".to_string());
    Some(reason)
}

/// YARA の規則の数(「rule 名前」で始まる行)。
fn count_yara_rules(text: &str) -> u64 {
    text.lines()
        .filter(|l| {
            let mut w = l.split_whitespace().skip_while(|w| matches!(*w, "private" | "global"));
            w.next() == Some("rule") && w.next().is_some()
        })
        .count() as u64
}

/// 利用者の追加の定義を検査して `dst` に写す。(読み込めた件数、無視したものと理由)を返す。
/// 壊れた行やファイルだけを無視し、全体は止めない。空のファイルは書かない。
fn install_extra(dst: &Path, src: Option<&Path>) -> (u64, Vec<String>) {
    // 前に作ったものは消す(追加の定義を外したら、読み込まない)
    let _ = fs::remove_dir_all(dst);
    let mut ignored = Vec::new();
    let Some(src) = src else { return (0, ignored) };
    let Ok(rd) = fs::read_dir(src) else {
        ignored.push(format!("{}: ディレクトリを開けません", src.display()));
        return (0, ignored);
    };
    let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect();
    files.sort();
    if files.is_empty() {
        return (0, ignored);
    }
    if fs::create_dir_all(dst).is_err() {
        ignored.push(format!("{}: 書けません", dst.display()));
        return (0, ignored);
    }
    let mut count = 0u64;
    let mut unchecked = false;
    for path in files {
        let fname = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if fname.starts_with('.') {
            continue;
        }
        let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let kind = match ext.as_str() {
            "hdb" | "hsb" | "ldb" | "ndb" => ext.as_str(),
            "yar" | "yara" => "yar",
            _ => {
                ignored.push(format!("{fname}: 対応していない拡張子です(hdb hsb ldb ndb yar)"));
                continue;
            }
        };
        let Ok(bytes) = fs::read(&path) else {
            ignored.push(format!("{fname}: 読めません"));
            continue;
        };
        if bytes.len() as u64 > 64 * MB {
            ignored.push(format!("{fname}: 64 MB を超えています"));
            continue;
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let out_path = dst.join(format!("{}.{}", fname.rsplit_once('.').map(|x| x.0).unwrap_or(&fname), kind));
        let (kept, n): (Vec<String>, u64) = if kind == "yar" {
            if text.trim().is_empty() {
                ignored.push(format!("{fname}: 空です"));
                continue;
            }
            (vec![text.trim_end().to_string()], count_yara_rules(&text))
        } else {
            let mut kept = Vec::new();
            for (i, raw) in text.lines().enumerate() {
                let line = raw.trim_end_matches('\r');
                if line.trim().is_empty() {
                    continue;
                }
                match check_extra_line(kind, line) {
                    Ok(l) => kept.push(l),
                    Err(why) => ignored.push(format!("{fname}:{}: {why}", i + 1)),
                }
            }
            let n = kept.len() as u64;
            (kept, n)
        };
        if kept.is_empty() {
            ignored.push(format!("{fname}: 読める定義がありません"));
            continue;
        }
        if write_lines(&out_path, &kept).is_err() {
            ignored.push(format!("{fname}: 書けません"));
            continue;
        }
        // ハッシュの定義は上で調べ切っている。ほかは ClamAV に読ませて確かめる
        if !matches!(kind, "hdb" | "hsb") {
            match clamav_rejects(&out_path) {
                None => unchecked = true,
                Some(r) if r.is_empty() => {}
                Some(reason) => {
                    // 行ごとの定義は、1 行ずつ確かめて、読める行だけ残す
                    let mut ok = Vec::new();
                    if kind != "yar" && kept.len() <= 500 {
                        let probe = dst.join(format!(".probe.{kind}"));
                        for (i, l) in kept.iter().enumerate() {
                            if write_lines(&probe, std::slice::from_ref(l)).is_ok() && clamav_rejects(&probe).is_none_or(|r| r.is_empty()) {
                                ok.push(l.clone());
                            } else {
                                ignored.push(format!("{fname}:{}: {}", i + 1, if reason.is_empty() { "ClamAV が読めません" } else { &reason }));
                            }
                        }
                        let _ = fs::remove_file(&probe);
                    } else {
                        ignored.push(format!("{fname}: {reason}"));
                    }
                    let _ = fs::remove_file(&out_path);
                    if ok.is_empty() || write_lines(&out_path, &ok).is_err() {
                        continue;
                    }
                    count += ok.len() as u64;
                    continue;
                }
            }
        }
        count += n;
    }
    if unchecked {
        ignored.push("clamscan がないので、ndb ldb yar は ClamAV で確かめていません".to_string());
    }
    if fs::read_dir(dst).map(|mut d| d.next().is_none()).unwrap_or(true) {
        let _ = fs::remove_dir(dst);
    }
    (count, ignored)
}

/// ClamAV の定義のファイル(main と daily)の作られた日と版。512 バイトの頭の
/// 「ClamAV-VDB:日付:版:件数:…」から読む。
pub fn clamav_versions() -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for cvd in ["main", "daily"] {
        for ext in ["cld", "cvd"] {
            let Ok(mut f) = fs::File::open(clamav_dir().join(format!("{cvd}.{ext}"))) else { continue };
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

fn count_lines(path: &Path) -> u64 {
    fs::File::open(path).map(|f| BufReader::new(f).lines().count() as u64).unwrap_or(0)
}

/// Android 向けの定義の件数(これが 0 なら、定義がまだ作られていない)。
pub fn db_signatures(db: &Path) -> u64 {
    KINDS.iter().map(|k| count_lines(&db.join(format!("android.{k}")))).sum()
}

/// ELF 向けの定義の件数。
pub fn db_elf_signatures(db: &Path) -> u64 {
    KINDS.iter().map(|k| count_lines(&db.join("elf").join(format!("elf.{k}")))).sum()
}

/// 追加の定義の件数(ハッシュ、ndb、ldb は行、YARA は規則の数)。
pub fn db_extra_signatures(db: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(db.join("ext")) else { return 0 };
    rd.filter_map(|e| e.ok().map(|e| e.path()))
        .map(|p| match p.extension().and_then(|e| e.to_str()) {
            Some("yar") => fs::read_to_string(&p).map(|t| count_yara_rules(&t)).unwrap_or(0),
            Some(_) => count_lines(&p),
            None => 0,
        })
        .sum()
}

/// ファイル全体のハッシュ。端末で、あるいはホストで計算したもの。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hashes {
    pub md5: Option<String>,
    pub sha256: Option<String>,
}

type HashMapSig = HashMap<String, Vec<(Option<u64>, String)>>;

/// ファイル全体のハッシュの定義(hdb と hsb のうち MD5 と SHA256 のもの)。キーはハッシュ、
/// 値は (大きさ、名前)。大きさが「*」の定義は大きさを問わない(None)。SHA1 の定義は使わない。
#[derive(Default)]
pub struct HashDb {
    md5: HashMapSig,
    sha256: HashMapSig,
}

impl HashDb {
    pub fn load(db: &Path) -> HashDb {
        let mut h = HashDb::default();
        let mut files = Vec::new();
        for kind in ["hdb", "hsb"] {
            files.push(db.join(format!("android.{kind}")));
            files.push(db.join("elf").join(format!("elf.{kind}")));
        }
        if let Ok(rd) = fs::read_dir(db.join("ext")) {
            let mut v: Vec<PathBuf> = rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("hdb" | "hsb")))
                .collect();
            v.sort();
            files.extend(v);
        }
        for path in files {
            let Ok(f) = fs::File::open(path) else { continue };
            for line in BufReader::new(f).lines().map_while(std::result::Result::ok) {
                let mut it = line.split(':');
                let (Some(hash), Some(size), Some(name)) = (it.next(), it.next(), it.next()) else { continue };
                let map = match hash.len() {
                    32 => &mut h.md5,
                    64 => &mut h.sha256,
                    _ => continue,
                };
                map.entry(hash.to_ascii_lowercase()).or_default().push((size.parse().ok(), name.to_string()));
            }
        }
        h
    }

    fn find<'a>(map: &'a HashMapSig, hash: &str, size: u64) -> Option<&'a str> {
        map.get(&hash.to_ascii_lowercase())?.iter().find(|(s, _)| s.is_none_or(|s| s == size)).map(|(_, n)| n.as_str())
    }

    pub fn lookup(&self, md5: &str, size: u64) -> Option<&str> {
        Self::find(&self.md5, md5, size)
    }

    pub fn lookup_sha256(&self, sha256: &str, size: u64) -> Option<&str> {
        Self::find(&self.sha256, sha256, size)
    }

    /// 持っているハッシュのどれかが当たれば、その名前。
    pub fn lookup_any(&self, hashes: &Hashes, size: u64) -> Option<&str> {
        hashes
            .sha256
            .as_deref()
            .and_then(|h| self.lookup_sha256(h, size))
            .or_else(|| hashes.md5.as_deref().and_then(|h| self.lookup(h, size)))
    }

    /// その名前が、ハッシュの定義の名前にあるか。
    pub fn has_name(&self, name: &str) -> bool {
        [&self.md5, &self.sha256].iter().any(|m| m.values().any(|v| v.iter().any(|(_, n)| n == name)))
    }

    pub fn has_md5(&self) -> bool {
        !self.md5.is_empty()
    }

    pub fn has_sha256(&self) -> bool {
        !self.sha256.is_empty()
    }

    pub fn len(&self) -> usize {
        self.md5.len() + self.sha256.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// バイト列(ndb)と論理署名(ldb)の定義の名前に、その名前があるか(当たったときだけ呼ぶので、1 行ずつ読む)。
pub fn has_pattern_name(db: &Path, name: &str) -> bool {
    let mut files = vec![];
    for kind in ["ndb", "ldb"] {
        files.push(db.join(format!("android.{kind}")));
        files.push(db.join("elf").join(format!("elf.{kind}")));
    }
    if let Ok(rd) = fs::read_dir(db.join("ext")) {
        files.extend(rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("ndb" | "ldb"))));
    }
    files.iter().any(|p| {
        fs::File::open(p).is_ok_and(|f| {
            BufReader::new(f).lines().map_while(std::result::Result::ok).any(|l| l.split([':', ';']).next() == Some(name))
        })
    })
}

/// 当たりの確かさ。名前がハッシュの定義にだけあれば `high`(ファイル全体のハッシュの一致)。
/// バイト列や論理署名の名前にもあるとき、どちらにもないときは `medium`。
pub fn confidence(db: &Path, hashdb: &HashDb, name: &str) -> &'static str {
    if hashdb.has_name(name) && !has_pattern_name(db, name) { "high" } else { "medium" }
}

/// 端末のファイルを `adb exec-out cat` で ClamAV に流して調べる(`dbs` は読ませる定義の場所)。当たった定義の名前を返す。
/// microSD には書かない(ClamAV の作業の置き場所はメモリの上の /tmp)。
pub fn scan_stream(dbs: &[PathBuf], serial: &str, remote: &str, timeout: Duration) -> Result<Vec<String>> {
    let mut src = Command::new("adb")
        .args(["-s", serial, "exec-out", "cat", remote])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CheckError::new("missing_tool", format!("adb: {e}")))?;
    let pipe = src.stdout.take().expect("piped");
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = ScanTemp(PathBuf::from(SCAN_TEMP).join(format!("sp-scanner-{}-{n}", std::process::id())));
    fs::create_dir_all(&tmp.0).map_err(|e| CheckError::new("write_failed", e.to_string()))?;
    let temp = format!("--tempdir={}", tmp.0.display());
    let max_scan = format!("--max-scansize={}M", MAX_SCAN_BYTES / 1_048_576);
    let mut args: Vec<String> = ["--no-summary", "--infected", "--stdout", "--leave-temps=no"].map(String::from).to_vec();
    args.push(temp);
    for d in dbs {
        args.push("-d".into());
        args.push(d.to_string_lossy().into_owned());
    }
    args.extend(["--max-filesize=64M".to_string(), max_scan, "-".to_string()]);
    let clam = Command::new("clamscan")
        .args(&args)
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
        tar.extend(tar_entry("main.hdb", b"aa:1:Andr.A-1\nbb:2:Win.B-1\ncc:3:Unix.Trojan.E-1\n"));
        tar.extend(tar_entry("main.ldb", b"Android.C-1;Engine;0;aa\nWin.D;x\nLinux.F-1;Engine;0;bb\nMultios.G-1;Engine;0;cc\n"));
        tar.extend([0u8; 1024]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        let mut file = vec![b' '; 512];
        file.extend(gz.finish().unwrap());
        let dir = std::env::temp_dir().join(format!("dc-cvd-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("main.cvd");
        fs::write(&p, &file).unwrap();
        let mut lines = new_lines();
        collect_from(&p, &mut lines).unwrap();
        assert_eq!(lines[0], vec!["aa:1:Andr.A-1"]);
        assert_eq!(lines[2], vec!["Android.C-1;Engine;0;aa"]);
        // ELF 向け(Unix. Linux. Multios.)は別の組に入る
        assert_eq!(lines[KINDS.len()], vec!["cc:3:Unix.Trojan.E-1"]);
        assert_eq!(lines[KINDS.len() + 2], vec!["Linux.F-1;Engine;0;bb", "Multios.G-1;Engine;0;cc"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_check() {
        let mb = 1024 * 1024;
        let android = clam_footprint(false, 0);
        let elf = clam_footprint(true, 0);
        assert_eq!(android, 30 * mb);
        assert_eq!(elf, 60 * mb);
        // 10 MB のファイル:10 + 10 + 30 + 40 = 90 MB(ELF 込みは 120 MB)
        assert!(stream_fits(10 * mb, Some(100 * mb), android));
        assert!(!stream_fits(10 * mb, Some(100 * mb), elf));
        assert!(stream_fits(10 * mb, Some(120 * mb), elf));
        assert!(!stream_fits(32 * mb, Some(100 * mb), android));
        assert!(!stream_fits(mb, None, android));
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sp-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn elf_signatures_only_for_native_and_fall_back_when_low_on_memory() {
        let mb = 1024 * 1024;
        let db = temp("plan");
        fs::write(db.join("android.hdb"), "aa:1:Andr.A-1\n").unwrap();
        // ELF 向けの定義がまだない:ネイティブでも Android 向けだけ
        let p = plan_db(&db, true, 5 * mb, Some(500 * mb)).unwrap();
        assert!(!p.elf);
        fs::create_dir_all(db.join("elf")).unwrap();
        fs::write(db.join("elf/elf.hdb"), "bb:1:Unix.X-1\n").unwrap();
        // APK には ELF 向けを読ませない
        let p = plan_db(&db, false, 5 * mb, Some(500 * mb)).unwrap();
        assert!(!p.elf);
        assert_eq!(p.dirs, vec![db.clone()]);
        // ネイティブには読ませる
        let p = plan_db(&db, true, 5 * mb, Some(500 * mb)).unwrap();
        assert!(p.elf);
        assert_eq!(p.dirs, vec![db.clone(), db.join("elf")]);
        // メモリが少ないと、Android 向けだけに戻す(5+5+60+40=110 > 100 >= 5+5+30+40=80)
        let p = plan_db(&db, true, 5 * mb, Some(100 * mb)).unwrap();
        assert!(!p.elf);
        // それでも足りなければ None
        assert!(plan_db(&db, true, 5 * mb, Some(60 * mb)).is_none());
        // 追加の定義があれば、どちらの組にも足される
        fs::create_dir_all(db.join("ext")).unwrap();
        fs::write(db.join("ext/x.hdb"), "cc:1:Test.Dummy\n").unwrap();
        let p = plan_db(&db, false, 5 * mb, Some(500 * mb)).unwrap();
        assert_eq!(p.dirs, vec![db.clone(), db.join("ext")]);
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn sha256_signatures_are_read_and_matched() {
        let db = temp("sha");
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        fs::write(db.join("android.hsb"), format!("{sha}:3:Andr.S-1\n{}:*:Andr.W-1:73\n", "ab".repeat(32))).unwrap();
        fs::create_dir_all(db.join("elf")).unwrap();
        fs::write(db.join("elf/elf.hdb"), "0123456789abcdef0123456789abcdef:9:Unix.M-1\n").unwrap();
        let h = HashDb::load(&db);
        assert!(h.has_sha256() && h.has_md5());
        assert_eq!(h.lookup_sha256(&sha.to_uppercase(), 3), Some("Andr.S-1"));
        assert_eq!(h.lookup_sha256(sha, 4), None);
        assert_eq!(h.lookup_sha256(&"ab".repeat(32), 12345), Some("Andr.W-1"));
        let both = Hashes { md5: Some("0123456789abcdef0123456789abcdef".into()), sha256: Some("00".repeat(32)) };
        assert_eq!(h.lookup_any(&both, 9), Some("Unix.M-1"));
        let _ = fs::remove_dir_all(&db);
    }

    #[test]
    fn extra_definitions_ignore_only_the_broken_parts() {
        let src = temp("extra-src");
        let out = temp("extra-out");
        let good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        fs::write(src.join("a.hsb"), format!("{good}:*:Test.Dummy-1\nnothex:1:Test.Bad\n{good}:abc:Test.BadSize\nonly:two\n\n")).unwrap();
        fs::write(src.join("empty.hdb"), "").unwrap();
        fs::write(src.join("blank.ndb"), "\n\n").unwrap();
        fs::write(src.join("notes.txt"), "x").unwrap();
        fs::write(src.join("r.yar"), "rule Test_Dummy { strings: $a = \"ABCD\" condition: $a }\n").unwrap();
        let (n, ignored) = install_extra(&out.join("ext"), Some(&src));
        // 読めるのは、ハッシュ 1 件と YARA 1 規則(clamscan がなければ YARA は確かめずに通す)
        assert_eq!(n, 2, "{ignored:?}");
        let text = ignored.join("\n");
        assert!(text.contains("a.hsb:2"), "{text}");
        assert!(text.contains("a.hsb:3"), "{text}");
        assert!(text.contains("a.hsb:4"), "{text}");
        assert!(text.contains("empty.hdb"), "{text}");
        assert!(text.contains("blank.ndb"), "{text}");
        assert!(text.contains("notes.txt"), "{text}");
        // 「*」の大きさには FLEVEL が足される。空のファイルは書かれない
        assert_eq!(fs::read_to_string(out.join("ext/a.hsb")).unwrap(), format!("{good}:*:Test.Dummy-1:73\n"));
        assert!(!out.join("ext/empty.hdb").exists());
        assert_eq!(db_extra_signatures(&out), 2);
        // 設定を外して作り直すと、前の追加の定義は消える
        let (n, _) = install_extra(&out.join("ext"), None);
        assert_eq!(n, 0);
        assert!(!out.join("ext").exists());
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&out);
    }

    /// ClamAV に読ませて確かめる部分(clamscan がある環境で)。壊れた YARA と壊れた行だけが無視される。
    #[test]
    fn extra_definitions_are_checked_by_clamav() {
        if !clamscan_available() {
            return;
        }
        let src = temp("extra-clam-src");
        let out = temp("extra-clam-out");
        fs::write(src.join("bad.yar"), "rule Test_Broken {").unwrap();
        fs::write(src.join("good.yar"), "rule Test_Dummy { strings: $a = \"ABCD marker\" condition: $a }\n").unwrap();
        fs::write(src.join("m.ndb"), "Test.Dummy-N:0:*:414243444546\nTest.BadHex:0:*:zz\n").unwrap();
        let (n, ignored) = install_extra(&out.join("ext"), Some(&src));
        let text = ignored.join("\n");
        assert_eq!(n, 2, "{text}");
        assert!(text.contains("bad.yar"), "{text}");
        assert!(text.contains("m.ndb:2"), "{text}");
        assert!(!out.join("ext/bad.yar").exists());
        assert_eq!(fs::read_to_string(out.join("ext/m.ndb")).unwrap(), "Test.Dummy-N:0:*:414243444546\n");
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn extra_line_checks() {
        assert!(check_extra_line("hdb", "0123456789abcdef0123456789abcdef:10:Test.A").is_ok());
        assert!(check_extra_line("hdb", "xyz:10:Test.A").is_err());
        assert!(check_extra_line("ndb", "Test.N:0:*:41424344").is_ok());
        assert!(check_extra_line("ndb", "Test.N:x:*:41").is_err());
        assert!(check_extra_line("ldb", "Test.L;Target:0;0;41").is_ok());
        assert!(check_extra_line("ldb", "Test.L").is_err());
        assert_eq!(count_yara_rules("rule A { }\nprivate rule B { }\n// rule C\n"), 2);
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

    #[test]
    fn confidence_by_definition_kind() {
        let db = temp("conf");
        fs::write(db.join("android.hdb"), "0123456789abcdef0123456789abcdef:100:Andr.H-1\n0123456789abcdef0123456789abcde0:5:Andr.Both-1\n").unwrap();
        fs::write(db.join("android.ndb"), "Andr.N-1:0:*:aabb\nAndr.Both-1:0:*:ccdd\n").unwrap();
        fs::write(db.join("android.ldb"), "Andr.L-1;Engine:51-255,Target:0;0;aa\n").unwrap();
        let h = HashDb::load(&db);
        assert_eq!(confidence(&db, &h, "Andr.H-1"), "high");
        assert_eq!(confidence(&db, &h, "Andr.N-1"), "medium");
        assert_eq!(confidence(&db, &h, "Andr.L-1"), "medium");
        assert_eq!(confidence(&db, &h, "Andr.Both-1"), "medium");
        assert_eq!(confidence(&db, &h, "Unknown"), "medium");
        let _ = fs::remove_dir_all(&db);
    }
}
