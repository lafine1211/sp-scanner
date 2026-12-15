//! 端末のファイルを少しずつホストの一時の置き場所に取り出し、まとめて ClamAV に調べさせる。
//!
//! ファイルごとに `clamscan` を起動すると、そのたびに定義を読み直す。ここでは、取り出した複数の
//! ファイルを 1 回の `clamscan` で調べるので、定義の読み込みはバッチごとに 1 回で済む。大きなファイル
//! (32 MB 超)も、ディスク上のファイルとしてバイト列の定義で調べられる。
//! 端末には何も書かない(読み取りだけ)。取り出したファイルは、終わっても、失敗しても、止められても消す。
//! 置き場所は既定でメモリの上の `/tmp`(microSD には書かない)。環境変数 `SP_SCANNER_TMP` で変えられる。

use crate::clam::{self, MAX_SCAN_BYTES, SPARE};
use crate::run::run;
use crate::{CheckError, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const MB: u64 = 1024 * 1024;
/// 置き場所の全体の上限(これ以上は使わない)。
const TOTAL_CAP: u64 = 256 * MB;
/// 1 回のバッチに集めるファイルの量の上限。
const DATA_CAP: u64 = 128 * MB;
/// 最初のバッチは小さくして、速さの測定を早く出す。
pub const FIRST_CAP: u64 = 16 * MB;
/// これ未満しか使えないときは、バッチで調べない。
const MIN_TOTAL: u64 = 24 * MB;
/// 展開のために、取り出したファイルのほかに必ず残す量。
const MIN_ROOM: u64 = 16 * MB;
/// 置き場所の空きから、ほかの用のために残す量。
const TMP_RESERVE: u64 = 8 * MB;

/// 一時の置き場所の持ち分。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// 1 バッチに集めるファイルの量の上限
    pub data_cap: u64,
    /// 1 ファイルだけのバッチで扱えるファイルの大きさの上限
    pub single_max: u64,
    /// 全体(ファイル + ClamAV が展開に使う量)
    pub total: u64,
}

/// いまのメモリと置き場所の空きから、持ち分を決める。`tmp_is_ram` のとき、置き場所はメモリを使うので、
/// ClamAV 自身(`clam_bytes`)と余り(`SPARE`)を引いたメモリに収める。足りなければ None。
pub fn budget(avail: Option<u64>, tmp_free: Option<u64>, clam_bytes: u64, tmp_is_ram: bool) -> Option<Budget> {
    let mut total = TOTAL_CAP;
    if tmp_is_ram {
        total = total.min(avail?.saturating_sub(clam_bytes + SPARE));
    }
    total = total.min(tmp_free?.saturating_sub(TMP_RESERVE));
    if total < MIN_TOTAL {
        return None;
    }
    Some(Budget { data_cap: (total / 2).min(DATA_CAP), single_max: total - MIN_ROOM, total })
}

/// 先頭から数えて、次にすること。
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// 先頭の `n` 個を 1 バッチにする
    Batch(usize),
    /// 先頭の 1 個は大きすぎて置き場所に入らない
    Oversize,
}

/// `sizes`(先頭から順)の先頭から、1 バッチ分を取る。`first_cap` があれば、その量まで。
pub fn next_batch(sizes: &[u64], b: &Budget, first_cap: Option<u64>) -> Next {
    let cap = first_cap.map_or(b.data_cap, |f| f.min(b.data_cap));
    let Some(&head) = sizes.first() else { return Next::Batch(0) };
    if head > b.single_max {
        return Next::Oversize;
    }
    if head > cap {
        return Next::Batch(1);
    }
    let mut sum = 0u64;
    let mut n = 0;
    for &s in sizes {
        if s > cap || sum + s > cap {
            break;
        }
        sum += s;
        n += 1;
    }
    Next::Batch(n)
}

/// 端末のファイルを手元に取り出す口。試験では差し替える。
pub trait Fetcher {
    /// `remote` を `dest` に書く。大きさが `size` と合えば true。
    fn fetch(&self, remote: &str, dest: &Path, size: u64, cancel: &AtomicBool) -> bool;
}

/// 取り出したファイルを調べる口。当たった(ファイル, 定義の名前)を返す。
pub trait BatchScanner {
    fn scan(&self, files: &[PathBuf], max_filesize: u64, max_scansize: u64, tempdir: &Path, cancel: &AtomicBool) -> Result<Vec<(PathBuf, String)>>;
}

/// `adb exec-out cat` で端末のファイルをファイルに書く(端末には何も書かない)。
pub struct AdbFetcher {
    pub serial: String,
}

impl Fetcher for AdbFetcher {
    fn fetch(&self, remote: &str, dest: &Path, size: u64, cancel: &AtomicBool) -> bool {
        let Ok(file) = fs::File::create(dest) else { return false };
        let Ok(mut child) = Command::new("adb")
            .args(["-s", &self.serial, "exec-out", "cat", remote])
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let deadline = Instant::now() + Duration::from_secs(60 + size / MB);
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

/// `clamscan` を 1 回起動して、ファイルの一覧を調べる。
pub struct ClamScanner {
    /// 読ませる定義の場所(バッチごとに、メモリに合わせて変わる)
    pub dbs: std::cell::RefCell<Vec<PathBuf>>,
}

impl BatchScanner for ClamScanner {
    fn scan(&self, files: &[PathBuf], max_filesize: u64, max_scansize: u64, tempdir: &Path, cancel: &AtomicBool) -> Result<Vec<(PathBuf, String)>> {
        let list = tempdir.join("list.txt");
        let text: String = files.iter().map(|f| format!("{}\n", f.display())).collect();
        fs::write(&list, text).map_err(|e| CheckError::new("write_failed", e.to_string()))?;
        let total: u64 = files.iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len()).sum();
        let mut args: Vec<String> = ["--no-summary", "--infected", "--stdout", "--leave-temps=no"].map(String::from).to_vec();
        args.push(format!("--tempdir={}", tempdir.display()));
        for d in self.dbs.borrow().iter() {
            args.push("-d".into());
            args.push(d.to_string_lossy().into_owned());
        }
        // clamscan の上限は 4 GB まで
        let mb = |b: u64| (b / MB).clamp(1, 4000);
        args.push(format!("--max-filesize={}M", mb(max_filesize)));
        args.push(format!("--max-scansize={}M", mb(max_scansize)));
        args.push("-f".into());
        args.push(list.to_string_lossy().into_owned());
        let mut child = Command::new("clamscan")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CheckError::new("missing_tool", format!("clamscan: {e}")))?;
        // 出力は別のスレッドで読む(読まないと、出力が多いときに止まる)
        let mut so = child.stdout.take().expect("piped");
        let mut se = child.stderr.take().expect("piped");
        let t_out = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut so, &mut s);
            s
        });
        let t_err = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut se, &mut s);
            s
        });
        let deadline = Instant::now() + Duration::from_secs(300 + 4 * (total / MB));
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s.code().unwrap_or(-1),
                Ok(None) if cancel.load(Ordering::Relaxed) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CheckError::new("cancelled", ""));
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CheckError::new("timeout", "clamscan"));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(CheckError::new("command_failed", e.to_string())),
            }
        };
        let out = t_out.join().unwrap_or_default();
        let err = t_err.join().unwrap_or_default();
        if status != 0 && status != 1 {
            return Err(CheckError::new("clamscan_failed", err.trim().chars().take(300).collect::<String>()));
        }
        Ok(clam::parse_clamscan(&out))
    }
}

/// 一時の置き場所。消すのは Drop(終わっても、失敗しても、止められても)。
pub struct Workdir(pub PathBuf);

impl Workdir {
    pub fn create(base: &Path) -> Result<Workdir> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("sp-scanner-b{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| CheckError::new("write_failed", e.to_string()))?;
        Ok(Workdir(dir))
    }
}

impl Drop for Workdir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 一時の置き場所の親と、置き場所がメモリの上か、取り出しに使ってよいか。
/// 既定の `/tmp` は、メモリの上のファイルシステム(tmpfs か ramfs)のときだけ使う。ディスクや microSD の上なら
/// 使わない(書き込みで寿命を縮めないため)。そのときは、取り出さずに、ハッシュだけで照らす。
/// `SP_SCANNER_TMP` で置き場所を指定したときは、利用者の選択なので、そのまま使う。
pub fn temp_base() -> (PathBuf, bool, bool) {
    match std::env::var_os("SP_SCANNER_TMP").filter(|p| !p.is_empty()) {
        Some(p) => (PathBuf::from(p), false, true),
        None => {
            let base = PathBuf::from(clam::SCAN_TEMP);
            let ram = ram_backed(&base);
            (base, true, ram)
        }
    }
}

/// そのパスがあるファイルシステムが、メモリの上(tmpfs か ramfs)か。`/proc/mounts` で一番長く合う場所を見る。
/// 読めなければ(Linux 以外を含む)false。
pub fn ram_backed(path: &Path) -> bool {
    let Ok(real) = fs::canonicalize(path) else { return false };
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else { return false };
    ram_backed_in(&mounts, &real)
}

fn ram_backed_in(mounts: &str, real: &Path) -> bool {
    let mut best: Option<(usize, &str)> = None;
    for line in mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(_), Some(point), Some(fstype)) = (f.next(), f.next(), f.next()) else { continue };
        let point = point.replace("\\040", " ");
        if real.starts_with(&point) && best.map_or(true, |(l, _)| point.len() >= l) {
            best = Some((point.len(), fstype));
        }
    }
    matches!(best, Some((_, "tmpfs" | "ramfs")))
}

/// 前に強制終了されて残った置き場所(持ち主のプロセスがもういないもの)を消す。
pub fn clean_stale(base: &Path) {
    if !Path::new("/proc/self").exists() {
        return;
    }
    let Ok(rd) = fs::read_dir(base) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("sp-scanner-") else { continue };
        let rest = rest.strip_prefix('b').unwrap_or(rest);
        let Some(pid) = rest.split('-').next().and_then(|p| p.parse::<u32>().ok()) else { continue };
        if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// 置き場所の空き(バイト)。`df` で読む。読めなければ None。
pub fn free_bytes(dir: &Path) -> Option<u64> {
    if let Some(v) = std::env::var("SP_SCANNER_TMP_FREE").ok().and_then(|v| v.parse().ok()) {
        return Some(v);
    }
    let out = run(&["df", "-Pk", &dir.to_string_lossy()], Duration::from_secs(10), None).ok()?;
    let kb: u64 = out.stdout.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()?;
    Some(kb * 1024)
}

/// 取り出して調べる 1 つのファイル。
#[derive(Debug, Clone)]
pub struct Item {
    pub remote: String,
    pub size: u64,
}

/// 1 バッチの結果。
#[derive(Debug, Default)]
pub struct BatchResult {
    /// 調べられたファイル(items の番号)と、当たった定義
    pub scanned: Vec<(usize, Vec<String>)>,
    /// 取り出せなかった、または調べられなかったファイル(呼び出した側がハッシュで照らす)
    pub failed: Vec<usize>,
    pub secs: f64,
}

/// `items` を順に、バッチで取り出して調べる。バッチごとに `on_batch` を呼ぶ。置き場所に入らない
/// ファイルは調べずに、番号を `oversize` に返す。`budget_for` は、いまのメモリで持ち分を決める。
pub fn run_batches(
    items: &[Item],
    fetcher: &dyn Fetcher,
    scanner: &dyn BatchScanner,
    base: &Path,
    budget_for: &dyn Fn() -> Option<Budget>,
    cancel: &AtomicBool,
    on_batch: &mut dyn FnMut(BatchResult),
) -> Result<Vec<usize>> {
    let mut oversize = Vec::new();
    let mut pos = 0;
    let mut first = true;
    let check = || if cancel.load(Ordering::Relaxed) { Err(CheckError::new("cancelled", "")) } else { Ok(()) };
    while pos < items.len() {
        check()?;
        let Some(b) = budget_for() else {
            // 置き場所もメモリも足りない:残りは調べずに、呼び出した側へ
            let mut r = BatchResult::default();
            r.failed = (pos..items.len()).collect();
            on_batch(r);
            return Ok(oversize);
        };
        let sizes: Vec<u64> = items[pos..].iter().take(4096).map(|i| i.size).collect();
        match next_batch(&sizes, &b, first.then_some(FIRST_CAP)) {
            Next::Oversize => {
                oversize.push(pos);
                pos += 1;
            }
            Next::Batch(0) => break,
            Next::Batch(n) => {
                first = false;
                let t = Instant::now();
                let wd = Workdir::create(base)?;
                let mut res = BatchResult::default();
                let mut files: Vec<(usize, PathBuf)> = Vec::new();
                let mut data = 0u64;
                for (k, it) in items[pos..pos + n].iter().enumerate() {
                    check()?;
                    let local = wd.0.join(format!("f{k}"));
                    if fetcher.fetch(&it.remote, &local, it.size, cancel) {
                        data += it.size;
                        files.push((pos + k, local));
                    } else {
                        let _ = fs::remove_file(&local);
                        res.failed.push(pos + k);
                    }
                }
                check()?;
                if !files.is_empty() {
                    let paths: Vec<PathBuf> = files.iter().map(|f| f.1.clone()).collect();
                    let max_file = files.iter().map(|f| items[f.0].size).max().unwrap_or(0);
                    let room = b.total.saturating_sub(data).clamp(MIN_ROOM, MAX_SCAN_BYTES);
                    match scanner.scan(&paths, max_file.max(MB), room, &wd.0, cancel) {
                        Ok(hits) => {
                            for (i, local) in &files {
                                let sigs = hits.iter().filter(|(p, _)| p == local).map(|(_, s)| s.clone()).collect();
                                res.scanned.push((*i, sigs));
                            }
                        }
                        Err(e) if e.code == "cancelled" => return Err(e),
                        Err(_) => res.failed.extend(files.iter().map(|f| f.0)),
                    }
                }
                drop(wd);
                res.secs = t.elapsed().as_secs_f64();
                on_batch(res);
                pos += n;
            }
        }
    }
    Ok(oversize)
}

#[cfg(test)]
mod tests {
    #[test]
    fn ram_backed_follows_the_longest_mount() {
        let m = "rootfs / ext4 rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n/dev/sda2 /tmp/disk ext4 rw 0 0\n";
        assert!(super::ram_backed_in(m, std::path::Path::new("/tmp")));
        assert!(super::ram_backed_in(m, std::path::Path::new("/tmp/x/y")));
        assert!(!super::ram_backed_in(m, std::path::Path::new("/tmp/disk/a")));
        assert!(!super::ram_backed_in(m, std::path::Path::new("/home/u")));
        assert!(!super::ram_backed_in("", std::path::Path::new("/tmp")));
    }

    use super::*;
    use std::cell::RefCell;

    fn b() -> Budget {
        Budget { data_cap: 100, single_max: 150, total: 200 }
    }

    #[test]
    fn budget_depends_on_memory_and_tmp() {
        // メモリ 135 MB、ClamAV 30 MB、余り 40 MB → 65 MB
        let x = budget(Some(135 * MB), Some(177 * MB), 30 * MB, true).unwrap();
        assert_eq!(x.total, 65 * MB);
        assert_eq!(x.data_cap, 32 * MB + MB / 2);
        assert_eq!(x.single_max, 49 * MB);
        // 足りなければ None
        assert_eq!(budget(Some(80 * MB), Some(177 * MB), 30 * MB, true), None);
        assert_eq!(budget(None, Some(177 * MB), 30 * MB, true), None);
        // 置き場所の空きが少なければ、そちらに合わせる
        assert_eq!(budget(Some(900 * MB), Some(50 * MB), 30 * MB, true).unwrap().total, 42 * MB);
        // メモリの上でない置き場所は、メモリを見ない。上限は 256 MB
        let d = budget(None, Some(10_000 * MB), 30 * MB, false).unwrap();
        assert_eq!((d.total, d.data_cap, d.single_max), (256 * MB, 128 * MB, 240 * MB));
    }

    #[test]
    fn batches_fill_up_to_cap() {
        assert_eq!(next_batch(&[40, 40, 40, 10], &b(), None), Next::Batch(2));
        assert_eq!(next_batch(&[40, 70, 10], &b(), None), Next::Batch(1));
        // 上限より大きいが、1 つなら入る
        assert_eq!(next_batch(&[120, 10], &b(), None), Next::Batch(1));
        // 1 つでも入らない
        assert_eq!(next_batch(&[151, 10], &b(), None), Next::Oversize);
        // 最初のバッチは小さく
        assert_eq!(next_batch(&[10, 10, 10, 10], &b(), Some(25)), Next::Batch(2));
        assert_eq!(next_batch(&[], &b(), None), Next::Batch(0));
    }

    struct FakeFetch {
        fail: Vec<&'static str>,
        seen: RefCell<Vec<String>>,
    }
    impl Fetcher for FakeFetch {
        fn fetch(&self, remote: &str, dest: &Path, size: u64, _: &AtomicBool) -> bool {
            if self.fail.contains(&remote) {
                return false;
            }
            fs::write(dest, vec![0u8; size as usize]).unwrap();
            self.seen.borrow_mut().push(remote.to_string());
            true
        }
    }
    /// 名前に "bad" を含む取り出し元のファイルに当たる。ファイルの中身で見分けるため、取り出し元の名前を
    /// 中身に入れる偽物の取り出し口と組み合わせる。ここでは、番号で当てる。
    struct FakeScan {
        hit_nth: Option<usize>,
        fail: bool,
        calls: RefCell<u32>,
        dirs: RefCell<Vec<PathBuf>>,
    }
    impl BatchScanner for FakeScan {
        fn scan(&self, files: &[PathBuf], _: u64, _: u64, tempdir: &Path, _: &AtomicBool) -> Result<Vec<(PathBuf, String)>> {
            *self.calls.borrow_mut() += 1;
            self.dirs.borrow_mut().push(tempdir.to_path_buf());
            assert!(files.iter().all(|f| f.exists()));
            if self.fail {
                return Err(CheckError::new("clamscan_failed", ""));
            }
            Ok(self.hit_nth.filter(|n| *n < files.len()).map(|n| (files[n].clone(), "Andr.Test-1".to_string())).into_iter().collect())
        }
    }

    fn items(sizes: &[(u64, &str)]) -> Vec<Item> {
        sizes.iter().map(|(s, n)| Item { remote: n.to_string(), size: *s }).collect()
    }

    fn tmpbase(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("spb-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn pipeline_maps_hits_batches_and_cleans_up() {
        let base = tmpbase("pipe");
        let its = items(&[(40, "/a"), (40, "/b"), (40, "/c"), (500, "/huge"), (10, "/d")]);
        let f = FakeFetch { fail: vec!["/c"], seen: RefCell::new(vec![]) };
        let s = FakeScan { hit_nth: Some(1), fail: false, calls: RefCell::new(0), dirs: RefCell::new(vec![]) };
        let mut got: Vec<BatchResult> = vec![];
        let cancel = AtomicBool::new(false);
        let over = run_batches(&its, &f, &s, &base, &|| Some(b()), &cancel, &mut |r| got.push(r)).unwrap();
        assert_eq!(over, vec![3]);
        // 1 バッチ目 /a /b /c(100 を超えない 40+40 まで → /a /b)、2 バッチ目 /c(取り出せない)、3 バッチ目 /d
        assert_eq!(*s.calls.borrow(), 2);
        assert_eq!(got[0].scanned.len(), 2);
        assert_eq!(got[0].scanned[1], (1, vec!["Andr.Test-1".to_string()]));
        assert_eq!(got[1].failed, vec![2]);
        assert!(got[1].scanned.is_empty());
        let scanned: Vec<usize> = got.iter().flat_map(|r| r.scanned.iter().map(|x| x.0)).collect();
        assert_eq!(scanned, vec![0, 1, 4]);
        // 置き場所は残っていない
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scanner_failure_marks_files_failed_and_cleans_up() {
        let base = tmpbase("fail");
        let its = items(&[(10, "/a"), (10, "/b")]);
        let f = FakeFetch { fail: vec![], seen: RefCell::new(vec![]) };
        let s = FakeScan { hit_nth: None, fail: true, calls: RefCell::new(0), dirs: RefCell::new(vec![]) };
        let mut got = vec![];
        let cancel = AtomicBool::new(false);
        run_batches(&its, &f, &s, &base, &|| Some(b()), &cancel, &mut |r| got.push(r)).unwrap();
        assert_eq!(got[0].failed, vec![0, 1]);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cancel_cleans_up_and_no_budget_hands_everything_back() {
        let base = tmpbase("cancel");
        let its = items(&[(10, "/a"), (10, "/b")]);
        let f = FakeFetch { fail: vec![], seen: RefCell::new(vec![]) };
        let s = FakeScan { hit_nth: None, fail: false, calls: RefCell::new(0), dirs: RefCell::new(vec![]) };
        let cancel = AtomicBool::new(true);
        let e = run_batches(&its, &f, &s, &base, &|| Some(b()), &cancel, &mut |_| {}).unwrap_err();
        assert_eq!(e.code, "cancelled");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        // 途中で止められても消える
        let cancel = AtomicBool::new(false);
        struct CancelFetch<'a>(&'a AtomicBool);
        impl Fetcher for CancelFetch<'_> {
            fn fetch(&self, _: &str, dest: &Path, size: u64, _: &AtomicBool) -> bool {
                fs::write(dest, vec![0u8; size as usize]).unwrap();
                self.0.store(true, Ordering::Relaxed);
                true
            }
        }
        let e = run_batches(&its, &CancelFetch(&cancel), &s, &base, &|| Some(b()), &cancel, &mut |_| {}).unwrap_err();
        assert_eq!(e.code, "cancelled");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        // 持ち分がなければ、全部を返す
        let cancel = AtomicBool::new(false);
        let mut got = vec![];
        run_batches(&its, &f, &s, &base, &|| None, &cancel, &mut |r| got.push(r)).unwrap();
        assert_eq!(got[0].failed, vec![0, 1]);
        assert_eq!(*s.calls.borrow(), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stale_dirs_of_dead_processes_are_removed() {
        let base = tmpbase("stale");
        let dead = base.join("sp-scanner-b4294967-0");
        let mine = base.join(format!("sp-scanner-b{}-9", std::process::id()));
        let other = base.join("keep-me");
        for d in [&dead, &mine, &other] {
            fs::create_dir_all(d).unwrap();
        }
        clean_stale(&base);
        if Path::new("/proc/self").exists() {
            assert!(!dead.exists());
        }
        assert!(mine.exists() && other.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
