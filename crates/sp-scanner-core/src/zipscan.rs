//! 大きな APK/jar の中身(コードのエントリ)を 1 つずつ取り出して調べるための部品。
//!
//! 一覧は `unzip -l`、取り出しは `unzip -p`(どちらも端末の toybox。読み取りだけで、端末には何も書かない)。
//! ここは、一覧の解析、調べるエントリの選び方、取り出し口だけを持つ。バッチ検査は `batch` を使う。

use crate::adb::Shell;
use crate::batch::{Fetcher, MB};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// ZIP の一覧の 1 行(ディレクトリではないもの)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    pub size: u64,
    /// CRC-32(`unzip -v` の一覧にだけある。取れなければ None で、重複の判定には使わない)
    pub crc: Option<u32>,
}

/// 一覧の解析結果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    pub entries: Vec<ZipEntry>,
    /// 末尾の「N files」の N(あれば)
    pub declared: Option<u64>,
}

impl Listing {
    /// 解析できた行の数と、末尾の件数が合うか(合わなければ、一覧が欠けたか読み違えた)。
    pub fn complete(&self, rows: usize) -> bool {
        self.declared.map_or(true, |d| d == rows as u64)
    }
}

/// `unzip -l` の出力を読む。名前は、サイズ・日付・時刻のあとから行末までなので、空白があってもよい。
/// 戻りは(一覧, 解析できた行の数(ディレクトリを含む))。解析できない行(ZIP の注意行など)は読み飛ばす。
pub fn parse_list(out: &str) -> (Listing, usize) {
    let mut l = Listing::default();
    let mut rows = 0usize;
    let mut in_body = false;
    for line in out.lines() {
        let t = line.trim_start();
        if t.starts_with("---") {
            if in_body {
                break; // 本体の終わり
            }
            in_body = true;
            continue;
        }
        if !in_body {
            continue;
        }
        let Some((size, rest)) = t.split_once(char::is_whitespace) else { continue };
        let Ok(size) = size.parse::<u64>() else { continue };
        let mut rest = rest.trim_start();
        // `unzip -v` の行は、日付の前に「方式 圧縮後の大きさ 率」がある。時刻のあとに CRC-32 が続く
        let mut verbose = false;
        if !rest.split_whitespace().next().map_or(false, is_date) {
            let mut it = rest;
            let mut ok = true;
            for _ in 0..3 {
                match it.split_once(char::is_whitespace) {
                    Some((_, r)) => it = r.trim_start(),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            rest = it;
            verbose = true;
        }
        let Some((date, rest)) = rest.split_once(char::is_whitespace) else { continue };
        let Some((time, rest)) = rest.trim_start().split_once(char::is_whitespace) else { continue };
        if !is_date(date) || !is_time(time) {
            continue;
        }
        let mut name = rest.trim_start();
        let mut crc = None;
        if verbose {
            let Some((c, n)) = name.split_once(char::is_whitespace) else { continue };
            if c.len() != 8 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            crc = u32::from_str_radix(c, 16).ok();
            name = n;
        }
        let name = name.trim_start_matches([' ', '\t']);
        if name.is_empty() {
            continue;
        }
        rows += 1;
        if !name.ends_with('/') {
            l.entries.push(ZipEntry { name: name.to_string(), size, crc });
        }
    }
    // 末尾の合計の行:「 50611400                     8417 files」
    if let Some(last) = out.lines().rev().find(|x| !x.trim().is_empty()) {
        let v: Vec<&str> = last.split_whitespace().collect();
        if v.len() >= 3 && matches!(v[v.len() - 1], "file" | "files") {
            l.declared = v[v.len() - 2].parse().ok();
        }
    }
    (l, rows)
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 5 && b[2] == b':' && b.iter().enumerate().all(|(i, c)| i == 2 || c.is_ascii_digit())
}

/// ZIP として開く価値のある名前か(拡張子。先頭が PK かどうかは、呼び出し側が端末で確かめる)。
pub fn looks_like_zip(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    [".apk", ".jar", ".zip", ".aar"].iter().any(|e| l.ends_with(e))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// 取り出して、バッチで調べる。`native` は ELF 向けの定義も使うか
    Scan { native: bool },
    /// 中にコードの入れ物(dex/so/jar/apk)があるが、最初の版では取り出さない(ネストは再帰しない)
    Nested,
    Ignore,
}

/// エントリの名前から、調べ方を決める。
pub fn pick(name: &str) -> Pick {
    let l = name.to_ascii_lowercase();
    if l == "androidmanifest.xml" {
        return Pick::Scan { native: false };
    }
    if !l.contains('/') && l.starts_with("classes") && l.ends_with(".dex") {
        return Pick::Scan { native: false };
    }
    if l.starts_with("lib/") && l.ends_with(".so") {
        return Pick::Scan { native: true };
    }
    if [".dex", ".so", ".jar", ".apk"].iter().any(|e| l.ends_with(e)) {
        return Pick::Nested;
    }
    Pick::Ignore
}

/// 取り出し口に渡す名前に使えないもの(`unzip` は名前をパターンとして読む。シェルの引用では防げない)。
fn extractable(name: &str) -> bool {
    !name.contains(['*', '?', '[', '\\', '\u{1}', '\n', '\r', '\0'])
}

/// ひとつの ZIP の調べ方の計画。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    pub scan: Vec<(ZipEntry, bool)>,
    /// 名前のせいで取り出せない(取り出し失敗に数える)
    pub unextractable: u64,
    pub nested: u64,
}

pub fn plan(entries: &[ZipEntry]) -> Plan {
    let mut p = Plan::default();
    for e in entries {
        match pick(&e.name) {
            Pick::Scan { native } => {
                if e.size == 0 {
                    continue;
                }
                if extractable(&e.name) {
                    p.scan.push((e.clone(), native));
                } else {
                    p.unextractable += 1;
                }
            }
            Pick::Nested => p.nested += 1,
            Pick::Ignore => {}
        }
    }
    p
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// 端末で、先頭が PK かを確かめる(ファイル名に拡張子がない ZIP 用ではなく、拡張子の合うものの念押し)。
pub fn is_zip_on_device(sh: &dyn Shell, path: &str) -> bool {
    sh.shell(&format!("head -c 2 {} 2>/dev/null", quote(path)), 20).starts_with("PK")
}

/// 端末の ZIP の一覧を取る。まず `unzip -v`(CRC-32 つき)、使えなければ `unzip -l`(CRC なし)。
/// 取れない、または欠けていれば None。
pub fn list_on_device(sh: &dyn Shell, path: &str) -> Option<Listing> {
    for flag in ["-v", "-l"] {
        let out = sh.shell(&format!("unzip {flag} {} 2>&1", quote(path)), 180);
        let (l, rows) = parse_list(&out);
        if rows > 0 && l.complete(rows) {
            return Some(l);
        }
    }
    None
}

/// 同じ(CRC-32, 大きさ)のエントリを、2 つ目から省くための記録。CRC-32 がないエントリは、省かない。
#[derive(Debug, Default)]
pub struct Seen(std::collections::HashSet<(u32, u64)>);

impl Seen {
    /// 初めて見る(調べる)なら true。重複なら false。
    pub fn first(&mut self, e: &ZipEntry) -> bool {
        match e.crc {
            Some(c) => self.0.insert((c, e.size)),
            None => true,
        }
    }
}

/// 取り出し口の `remote` は「ZIP の場所 + 区切り + エントリの名前」。
pub const SEP: char = '\u{1}';

pub fn key(zip: &str, entry: &str) -> String {
    format!("{zip}{SEP}{entry}")
}

/// `adb exec-out unzip -p` で、ZIP の 1 エントリをファイルに書く(端末には何も書かない)。
pub struct ZipFetcher {
    pub serial: String,
}

impl Fetcher for ZipFetcher {
    fn fetch(&self, remote: &str, dest: &Path, size: u64, cancel: &AtomicBool) -> bool {
        let Some((zip, entry)) = remote.split_once(SEP) else { return false };
        if !extractable(entry) {
            return false;
        }
        let Ok(file) = fs::File::create(dest) else { return false };
        let cmd = format!("unzip -p {} {}", quote(zip), quote(entry));
        let Ok(mut child) = Command::new("adb")
            .args(["-s", &self.serial, "exec-out", &cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let deadline = Instant::now() + Duration::from_secs(60 + 2 * (size / MB));
        let ok = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s.success(),
                Ok(None) if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => break false,
            }
        };
        ok && fs::metadata(dest).map(|m| m.len() == size).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Archive:  /x/a b.apk\n  Length      Date    Time    Name\n---------  ---------- -----   ----\n\
        \x20     620  2009-01-01 00:00   res/drawable/ic secure.png\n\
        \x20       0  2009-01-01 00:00   res/\n\
        \x20 30000000  2009-01-01 00:00   classes.dex\n\
        warning [a.apk]: extra bytes\n\
        \x20     100  2009-01-01 00:00   lib/arm64-v8a/libx.so\n\
        ---------                     -------\n\
        \x2030000720                     4 files\n";

    #[test]
    fn list_handles_spaces_dirs_and_warnings() {
        let (l, rows) = parse_list(SAMPLE);
        assert_eq!(rows, 4);
        assert_eq!(l.declared, Some(4));
        assert!(l.complete(rows));
        let names: Vec<&str> = l.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["res/drawable/ic secure.png", "classes.dex", "lib/arm64-v8a/libx.so"]);
        assert_eq!(l.entries[1].size, 30_000_000);
    }

    #[test]
    fn verbose_listing_gives_crc() {
        let v = "Archive:  a.apk\n Length   Method    Size  Cmpr    Date    Time   CRC-32   Name\n--------  ------  ------- ---- ---------- ----- --------  ----\n\
              \x20    620  Stored      620   0% 2009-01-01 00:00 63dd40cf  res/a b.png\n\
              \x20      0  Stored        0   0% 2009-01-01 00:00 00000000  res/\n\
              \x20   924  Defl:N      451  51% 2009-01-01 00:00 6c984763  classes.dex\n\
              --------          -------  ---                            -------\n\
              \x201544         1071  30%                            3 files\n";
        let (l, rows) = parse_list(v);
        assert_eq!((rows, l.declared), (3, Some(3)));
        assert_eq!(l.entries[0], ZipEntry { name: "res/a b.png".into(), size: 620, crc: Some(0x63dd40cf) });
        assert_eq!(l.entries[1].crc, Some(0x6c984763));
        // -l の一覧は CRC がない
        assert_eq!(parse_list(SAMPLE).0.entries[0].crc, None);
    }

    #[test]
    fn duplicates_need_same_crc_and_size_and_crc_present() {
        let e = |n: &str, size, crc| ZipEntry { name: n.into(), size, crc };
        let mut s = Seen::default();
        assert!(s.first(&e("a/libc.so", 10, Some(1))));
        assert!(!s.first(&e("b/libc.so", 10, Some(1)))); // 重複
        assert!(s.first(&e("c/libc.so", 11, Some(1)))); // CRC が同じでも、大きさが違う
        assert!(s.first(&e("d/libc.so", 10, Some(2))));
        // CRC がなければ、全部調べる
        assert!(s.first(&e("x", 5, None)));
        assert!(s.first(&e("x", 5, None)));
    }

    #[test]
    fn short_listing_is_incomplete() {
        let cut = SAMPLE.replace("4 files", "9 files");
        let (l, rows) = parse_list(&cut);
        assert!(!l.complete(rows));
        let (l, rows) = parse_list("unzip: bad archive\n");
        assert_eq!(rows, 0);
        assert!(l.entries.is_empty());
    }

    #[test]
    fn picking_by_name() {
        assert_eq!(pick("classes.dex"), Pick::Scan { native: false });
        assert_eq!(pick("classes12.dex"), Pick::Scan { native: false });
        assert_eq!(pick("AndroidManifest.xml"), Pick::Scan { native: false });
        assert_eq!(pick("lib/arm64-v8a/libmsoandroid.so"), Pick::Scan { native: true });
        assert_eq!(pick("assets/p.dex"), Pick::Nested);
        assert_eq!(pick("res/raw/inner.apk"), Pick::Nested);
        assert_eq!(pick("assets/x.so"), Pick::Nested);
        assert_eq!(pick("res/layout/a.xml"), Pick::Ignore);
        assert_eq!(pick("META-INF/MANIFEST.MF"), Pick::Ignore);
    }

    #[test]
    fn plan_skips_empty_and_unextractable() {
        let e = |n: &str, s| ZipEntry { name: n.into(), size: s, crc: None };
        let p = plan(&[e("classes.dex", 10), e("classes2.dex", 0), e("lib/a/l[1].so", 5), e("assets/z.jar", 7), e("a.txt", 1), e("lib/a/b.so", 3)]);
        assert_eq!(p.scan.iter().map(|x| (x.0.name.as_str(), x.1)).collect::<Vec<_>>(), [("classes.dex", false), ("lib/a/b.so", true)]);
        assert_eq!((p.unextractable, p.nested), (1, 1));
    }

    #[test]
    fn zip_names_and_quoting() {
        assert!(looks_like_zip("/system/app/X.APK"));
        assert!(!looks_like_zip("/system/lib64/libc.so"));
        assert_eq!(quote("a'b; rm -rf /"), "'a'\\''b; rm -rf /'");
        assert_eq!(key("/a.apk", "classes.dex").split_once(SEP), Some(("/a.apk", "classes.dex")));
    }
}
