//! 調べ方を選んで調べる。進み具合と推定の残り時間を知らせ、取り消しを受け付ける。
//!
//! 端末には何も書かない。ファイルは `adb exec-out cat` でホストの一時の置き場所(既定はメモリの上の
//! `/tmp`。microSD には書かない)に少しずつ取り出し、バッチごとに `clamscan` を 1 回だけ動かして、
//! すべての定義(バイト列の定義も)で調べる(`batch`)。置き場所に入らない大きなファイルと、取り出せない
//! ファイル、ClamAV が失敗したファイルだけ、端末の上で MD5 と SHA-256 を計算して(端末に sha256sum が
//! なければ、流してホストで計算して)、ファイル全体のハッシュの定義と照らす。

use crate::adb::{pick_device, Shell};
use crate::batch;
use crate::checks;
use crate::clam;
use crate::device::{self, Package};
use crate::report::{Level, Report};
use crate::{CheckError, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 設定と権限だけ。ファイルは抜き出さない
    Quick,
    /// 利用者が入れたアプリ
    User,
    /// 選んだアプリ
    App,
    /// 利用者のアプリ、見慣れない名前のシステムのアプリ、アプリの起動に使う Android 本体のファイル
    Default,
    /// システムの領域をすべて
    Deep,
}

impl Mode {
    pub const ALL: [Mode; 5] = [Mode::Quick, Mode::User, Mode::App, Mode::Default, Mode::Deep];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Quick => "quick",
            Mode::User => "user",
            Mode::App => "app",
            Mode::Default => "default",
            Mode::Deep => "deep",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.name() == s)
    }
}

/// 調べている間の知らせ。
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Device { model: String },
    /// 段階(connect、checks、listing、scan)。scan のときは数と見積もりも入る
    Progress(Progress),
    Found { package: String, signature: String, path: String },
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Progress {
    pub phase: &'static str,
    pub percent: u32,
    pub eta_secs: Option<u64>,
    pub done_files: u64,
    pub total_files: u64,
    pub done_bytes: u64,
    pub total_bytes: u64,
}

/// ハッシュで照らす速さと、バッチで ClamAV に調べさせる速さを別々に測り、残りの量から残り時間を出す。
#[derive(Debug, Default)]
pub struct Estimator {
    pub total_files: u64,
    pub done_files: u64,
    pub hash_total: u64,
    pub hashed: u64,
    pub hash_secs: f64,
    pub stream_total: u64,
    pub streamed: u64,
    pub stream_secs: f64,
}

impl Estimator {
    pub fn eta(&self) -> Option<u64> {
        let part = |total: u64, done: u64, secs: f64| -> Option<f64> {
            let left = total.saturating_sub(done);
            if left == 0 {
                return Some(0.0);
            }
            if done == 0 || secs <= 0.0 {
                return None;
            }
            Some(left as f64 / (done as f64 / secs))
        };
        let h = part(self.hash_total, self.hashed, self.hash_secs)?;
        let s = part(self.stream_total, self.streamed, self.stream_secs)?;
        Some((h + s) as u64)
    }

    /// 済んだ割合。残り時間が見積もれたら、かかった時間の割合で出す(ハッシュは速く、ClamAV は
    /// 遅いので、量の割合だと「56% なのに残り 18 分」のように残り時間とかみ合わない)。
    /// 見積もれる前(最初の数ファイル)は、量の割合で出す。
    pub fn percent(&self) -> u32 {
        let spent = self.hash_secs + self.stream_secs;
        if let Some(eta) = self.eta() {
            if spent + eta as f64 > 0.0 {
                return ((100.0 * spent / (spent + eta as f64)) as u32).min(99);
            }
        }
        let total = (self.hash_total + self.stream_total).max(1);
        ((100 * (self.hashed + self.streamed)) / total).min(99) as u32
    }

    pub fn progress(&self) -> Progress {
        Progress {
            phase: "scan",
            percent: self.percent(),
            eta_secs: self.eta(),
            done_files: self.done_files,
            total_files: self.total_files,
            done_bytes: self.hashed + self.streamed,
            total_bytes: self.hash_total + self.stream_total,
        }
    }
}

fn phase(emit: &mut dyn FnMut(Event), name: &'static str) {
    emit(Event::Progress(Progress { phase: name, ..Default::default() }));
}

/// つないでいる Android を調べる。`cancel` が立ったら、抜き出したファイルを消して `cancelled` を返す。
pub fn scan(mode: Mode, packages: &[String], cancel: &AtomicBool, emit: &mut dyn FnMut(Event)) -> Result<Report> {
    if mode == Mode::App && packages.is_empty() {
        return Err(CheckError::new("no_package", ""));
    }
    let t0 = Instant::now();
    let db = crate::db_dir();
    let mut rep = Report {
        mode: mode.name().into(),
        signatures: clam::db_signatures(&db),
        signatures_elf: clam::db_elf_signatures(&db),
        signatures_extra: clam::db_extra_signatures(&db),
        ..Default::default()
    };
    if rep.signatures == 0 {
        return Err(CheckError::new("no_android_db", db.display().to_string()));
    }
    phase(emit, "connect");
    let adb = pick_device()?;
    let info = device::read_props(&adb);
    rep.device = info.clone();
    rep.device.insert("serial".into(), adb.serial.clone());
    emit(Event::Device { model: info.get("ro.product.model").cloned().unwrap_or_default() });
    let check_cancel = || if cancel.load(Ordering::Relaxed) { Err(CheckError::new("cancelled", "")) } else { Ok(()) };

    phase(emit, "checks");
    let pkgs = device::list_packages(&adb);
    rep.device.insert("packages_system".into(), pkgs.iter().filter(|p| p.system).count().to_string());
    rep.device.insert("packages_user".into(), pkgs.iter().filter(|p| !p.system).count().to_string());
    check_cancel()?;

    let (apps, framework): (Vec<Package>, Vec<String>) = if mode == Mode::App {
        let missing: Vec<&String> = packages.iter().filter(|n| !pkgs.iter().any(|p| &p.name == *n)).collect();
        if !missing.is_empty() {
            return Err(CheckError::new("package_not_found", missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")));
        }
        let chosen: Vec<Package> = pkgs.iter().filter(|p| packages.contains(&p.name)).cloned().collect();
        let mut whole = Report::default();
        checks::check_special_access(&adb, &pkgs, &mut whole);
        rep.findings.extend(whole.findings.into_iter().filter(|f| packages.contains(&f.subject)));
        for p in &chosen {
            checks::app_details(&adb, p, &mut rep);
        }
        (chosen, vec![])
    } else {
        checks::check_build(&info, checks::now_year_month(), &mut rep);
        for p in pkgs.iter().filter(|p| !p.system) {
            if !matches!(p.installer.as_str(), "com.android.vending" | "com.google.android.packageinstaller") {
                let inst = if p.installer.is_empty() { "unknown" } else { &p.installer };
                rep.add(Level::Info, "sideloaded", &p.name, inst);
            }
        }
        checks::check_special_access(&adb, &pkgs, &mut rep);
        let unusual = checks::check_unusual_system_apps(&info, &pkgs, &mut rep);
        let user: Vec<Package> = pkgs.iter().filter(|p| !p.system).cloned().collect();
        match mode {
            Mode::Quick => (vec![], vec![]),
            Mode::User => (user, vec![]),
            Mode::Default => (user.into_iter().chain(unusual).collect(), device::framework_files(&adb, false)),
            _ => (pkgs.clone(), device::framework_files(&adb, true)),
        }
    };
    check_cancel()?;

    // 調べる対象:選んだアプリの APK(分割 APK も)と、アプリの起動に使う Android 本体のファイル
    phase(emit, "listing");
    let mut targets: Vec<(String, String)> = Vec::new(); // (端末の場所, どのアプリか)
    if !apps.is_empty() {
        let paths = device::apk_paths(&adb, &apps);
        for p in &apps {
            for path in &paths[&p.name] {
                targets.push((path.clone(), p.name.clone()));
            }
        }
    }
    targets.extend(framework.into_iter().map(|f| (f, "framework".to_string())));
    if targets.is_empty() {
        rep.seconds = t0.elapsed().as_secs_f64();
        return Ok(rep);
    }
    let all_paths: Vec<String> = targets.iter().map(|t| t.0.clone()).collect();
    // 読めないファイルは大きさが返らない(調べられないので、数えて知らせる)
    let sizes = device::remote_sizes(&adb, &all_paths);
    let unreadable = report_unreadable(&targets, &sizes, &mut rep);
    rep.skipped_files = unreadable;
    // 読めるファイルを、ネイティブ(ELF 向けの定義も使う)とそれ以外に分ける
    let readable: Vec<&(String, String)> = targets.iter().filter(|t| sizes.contains_key(&t.0)).collect();
    let mut est = Estimator {
        total_files: readable.len() as u64,
        stream_total: readable.iter().map(|t| sizes[&t.0]).sum(),
        ..Default::default()
    };
    emit(Event::Progress(est.progress()));
    let hashdb = clam::HashDb::load(&db);
    let want = device::Want { md5: hashdb.has_md5(), sha256: hashdb.has_sha256(), device_sha256sum: hashdb.has_sha256() && device::has_sha256sum(&adb) };
    let (base, tmp_is_ram, tmp_allowed) = batch::temp_base();
    if !tmp_allowed {
        rep.add(Level::Info, "tmp_not_ram", base.display().to_string(), "");
    }
    batch::clean_stale(&base);
    let fetcher = batch::AdbFetcher { serial: adb.serial.clone() };
    let scanner = batch::ClamScanner { dbs: Default::default() };

    // ハッシュだけで照らす:端末の上で MD5(と SHA-256)を計算し、ファイル全体のハッシュの定義と照らす
    let hash_check = |files: &[&(String, String)], est: &mut Estimator, rep: &mut Report, emit: &mut dyn FnMut(Event)| {
        for part in files.chunks(4) {
            let t = Instant::now();
            let paths: Vec<String> = part.iter().map(|t| t.0.clone()).collect();
            let sums = device::remote_hashes(&adb, &paths, want);
            est.hash_secs += t.elapsed().as_secs_f64();
            for (remote, owner) in part.iter().map(|t| (&t.0, &t.1)) {
                let size = sizes[remote];
                est.hashed += size;
                est.done_files += 1;
                rep.scanned_files += 1;
                rep.scanned_bytes += size;
                if let Some(sig) = sums.get(remote).and_then(|h| hashdb.lookup_any(h, size)) {
                    rep.add(Level::Danger, "malware", owner, format!("{sig} {remote}"));
                    emit(Event::Found { package: owner.clone(), signature: sig.to_string(), path: remote.clone() });
                }
            }
            emit(Event::Progress(est.progress()));
        }
    };
    // バッチで使える持ち分と定義の組を、いまのメモリで決める。ELF 向けの定義を足した組が入らなければ、
    // Android 向けだけに戻す。
    let probe = |native: bool| -> Option<(batch::Budget, clam::DbPlan)> {
        if !tmp_allowed {
            return None;
        }
        let avail = clam::mem_available();
        let free = batch::free_bytes(&base);
        clam::db_choices(&db, native)
            .into_iter()
            .find_map(|(plan, clam_bytes)| batch::budget(avail, free, clam_bytes, tmp_is_ram).map(|b| (b, plan)))
    };

    let mut hash_fallback = 0u64;
    let mut elf_degraded = 0u64;
    let mut large_hash: Vec<&(String, String)> = Vec::new();
    for native in [false, true] {
        let group: Vec<&(String, String)> =
            readable.iter().copied().filter(|t| (device::file_kind(&t.0) == device::FileKind::Native) == native).collect();
        if group.is_empty() {
            continue;
        }
        // 置き場所に入らない大きなファイルと、メモリが足りないときのファイルは、ハッシュだけで照らす
        let first = probe(native);
        let to_hash = first.is_none();
        let (fit, over): (Vec<_>, Vec<_>) = match first {
            Some((b, _)) => group.iter().partition(|t| sizes[&t.0] <= b.single_max),
            None => (vec![], group.iter().collect()),
        };
        let over: Vec<&(String, String)> = over.into_iter().copied().collect();
        for t in &over {
            let sz = sizes[&t.0];
            est.stream_total -= sz;
            est.hash_total += sz;
        }
        if to_hash {
            hash_fallback += over.len() as u64;
        } else {
            large_hash.extend(over.iter().copied());
        }
        hash_check(&over, &mut est, &mut rep, emit);
        let items: Vec<batch::Item> = fit.iter().map(|t| batch::Item { remote: t.0.clone(), size: sizes[&t.0] }).collect();
        let fit: Vec<&(String, String)> = fit.into_iter().copied().collect();
        let budget_for = || {
            let (b, plan) = probe(native)?;
            *scanner.dbs.borrow_mut() = plan.dirs;
            Some(b)
        };
        let mut on_batch = |r: batch::BatchResult| {
            est.stream_secs += r.secs;
            for (i, sigs) in &r.scanned {
                let (remote, owner) = (&fit[*i].0, &fit[*i].1);
                let size = sizes[remote];
                est.streamed += size;
                est.done_files += 1;
                rep.scanned_files += 1;
                rep.scanned_bytes += size;
                if native && db.join("elf").is_dir() && scanner.dbs.borrow().iter().all(|d| d != &db.join("elf")) {
                    elf_degraded += 1;
                }
                for sig in sigs {
                    rep.add(Level::Danger, "malware", owner, format!("{sig} {remote}"));
                    emit(Event::Found { package: owner.clone(), signature: sig.clone(), path: remote.clone() });
                }
            }
            // 取り出せない、または ClamAV が失敗したファイルは、ハッシュだけで照らす(調べ全体は止めない)
            let failed: Vec<&(String, String)> = r.failed.iter().map(|i| fit[*i]).collect();
            for t in &failed {
                let sz = sizes[&t.0];
                est.stream_total -= sz;
                est.hash_total += sz;
            }
            hash_fallback += failed.len() as u64;
            hash_check(&failed, &mut est, &mut rep, emit);
            emit(Event::Progress(est.progress()));
        };
        let leftover = batch::run_batches(&items, &fetcher, &scanner, &base, &budget_for, cancel, &mut on_batch)?;
        // 途中でメモリが減って入らなくなったファイル
        let late: Vec<&(String, String)> = leftover.iter().map(|i| fit[*i]).collect();
        for t in &late {
            let sz = sizes[&t.0];
            est.stream_total -= sz;
            est.hash_total += sz;
        }
        large_hash.extend(late.iter().copied());
        hash_check(&late, &mut est, &mut rep, emit);
    }
    if !large_hash.is_empty() {
        let mb: u64 = large_hash.iter().map(|t| sizes[&t.0]).sum::<u64>() / 1_048_576;
        rep.add(Level::Info, "large_hash_only", large_hash.len().to_string(), format!("{mb} MB"));
    }
    if hash_fallback > 0 {
        rep.add(Level::Info, "hash_fallback", hash_fallback.to_string(), "");
    }
    if elf_degraded > 0 {
        rep.add(Level::Info, "elf_db_skipped", elf_degraded.to_string(), "");
    }
    let total = est.hash_total + est.stream_total;
    emit(Event::Progress(Progress {
        phase: "scan",
        percent: 100,
        eta_secs: Some(0),
        done_files: est.total_files,
        total_files: est.total_files,
        done_bytes: total,
        total_bytes: total,
    }));
    let system_pkgs: std::collections::BTreeSet<String> = pkgs.iter().filter(|p| p.system).map(|p| p.name.clone()).collect();
    crate::advice::add_advice(&mut rep, &system_pkgs);
    rep.seconds = t0.elapsed().as_secs_f64();
    Ok(rep)
}

/// 読めなかった対象(root でない adb では、読めないファイルがある)を、種類ごとに数えて報告に足す。
/// 「当たりなし」が「安全」と読まれないよう、ライブラリ、アプリ、設定を分けて出す。返すのは合計。
pub fn report_unreadable(
    targets: &[(String, String)],
    sizes: &std::collections::BTreeMap<String, u64>,
    rep: &mut Report,
) -> u64 {
    use device::{file_kind, FileKind};
    let mut by: [(&'static str, Vec<&str>); 3] = [("unreadable_native", vec![]), ("unreadable_app", vec![]), ("unreadable_config", vec![])];
    for (path, _) in targets.iter().filter(|t| !sizes.contains_key(&t.0)) {
        let i = match file_kind(path) {
            FileKind::Native => 0,
            FileKind::App => 1,
            FileKind::Config => 2,
        };
        by[i].1.push(path);
    }
    let mut total = 0;
    for (code, paths) in by {
        if paths.is_empty() {
            continue;
        }
        total += paths.len() as u64;
        let sample = paths.iter().take(3).map(|p| p.rsplit('/').next().unwrap_or(p)).collect::<Vec<_>>().join(", ");
        rep.add(Level::Info, code, paths.len().to_string(), sample);
    }
    total
}

/// 端末の情報(調べずに表示するだけ)。ビルドの情報と、アプリの数。
pub fn device_info() -> Result<std::collections::BTreeMap<String, String>> {
    let adb = pick_device()?;
    let mut info = device::read_props(&adb);
    let pkgs = device::list_packages(&adb);
    info.insert("serial".into(), adb.serial.clone());
    info.insert("packages_system".into(), pkgs.iter().filter(|p| p.system).count().to_string());
    info.insert("packages_user".into(), pkgs.iter().filter(|p| !p.system).count().to_string());
    Ok(info)
}

/// アプリ検査で選ぶアプリ。利用者のアプリを先に、名前の順に。
pub fn packages_for_picker() -> Result<Vec<Package>> {
    let adb = pick_device()?;
    let mut v = device::list_packages(&adb as &dyn Shell);
    v.sort_by(|a, b| (a.system, &a.name).cmp(&(b.system, &b.name)));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eta_from_hash_and_stream_rates() {
        let mut e = Estimator { total_files: 10, hash_total: 1000, stream_total: 1000, ..Default::default() };
        assert_eq!(e.eta(), None);
        e.hashed = 200;
        e.hash_secs = 2.0; // 100 B/s
        assert_eq!(e.eta(), None); // 流す速さがまだ分からない
        e.streamed = 100;
        e.stream_secs = 0.5; // 200 B/s
        // 残り: ハッシュ 800/100 = 8 秒、流す 900/200 = 4.5 秒
        assert_eq!(e.eta(), Some(12));
        // かかった 2.5 秒と残り 12 秒から
        assert_eq!(e.percent(), (100.0 * 2.5 / 14.5) as u32);
        // 大きなファイルがなければ、流す速さだけで出る
        let e = Estimator { stream_total: 1000, streamed: 500, stream_secs: 5.0, ..Default::default() };
        assert_eq!(e.eta(), Some(5));
    }

    #[test]
    fn modes_round_trip() {
        for m in Mode::ALL {
            assert_eq!(Mode::parse(m.name()), Some(m));
        }
        assert_eq!(Mode::parse("x"), None);
    }

    #[test]
    fn unreadable_files_are_reported_by_kind() {
        let targets: Vec<(String, String)> = [
            "/vendor/lib64/libsecret.so",
            "/vendor/lib64/libother.so",
            "/data/app/x/base.apk",
            "/system/etc/init/a.rc",
            "/system/lib64/libc.so",
        ]
        .iter()
        .map(|p| (p.to_string(), "o".to_string()))
        .collect();
        let sizes: std::collections::BTreeMap<String, u64> = [("/system/lib64/libc.so".to_string(), 10)].into();
        let mut rep = Report::default();
        assert_eq!(report_unreadable(&targets, &sizes, &mut rep), 4);
        let got: Vec<(&str, &str)> = rep.findings.iter().map(|f| (f.code, f.subject.as_str())).collect();
        assert_eq!(got, vec![("unreadable_native", "2"), ("unreadable_app", "1"), ("unreadable_config", "1")]);
    }
}
