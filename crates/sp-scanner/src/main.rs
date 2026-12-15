//! sp-scanner の CLI。画面のない機械(Raspberry Pi Zero など)で使う。
//!
//!   sp-scanner scan [--mode quick|user|app|default|deep] [--package NAME ...] [--zip] [--json] [--lang ja|en]
//!   sp-scanner build-db     ClamAV の定義から Android 向けと ELF 向けの定義を作る(追加の定義も取り込む)
//!   sp-scanner status       USB でつないだ Android の状態
//!   sp-scanner packages     入っているアプリ(アプリ検査で選ぶ名前)

use sp_scanner_core::adb::{device_state, DeviceState};
use sp_scanner_core::text::{self, Lang};
use sp_scanner_core::{clam, scan, CheckError, Event, Level, Mode, Report};
use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static CANCEL: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    CANCEL.store(true, Ordering::SeqCst);
}

const USAGE: &str = "usage:
  sp-scanner scan [--mode quick|user|app|default|deep] [--package NAME ...] [--zip] [--json] [--lang ja|en]
  sp-scanner build-db
  sp-scanner status
  sp-scanner packages";

fn mode_label(m: Mode, lang: Lang) -> &'static str {
    match (m, lang) {
        (Mode::Quick, Lang::Ja) => "クイック(設定と権限だけ。ファイルは抜き出さない)",
        (Mode::User, Lang::Ja) => "ユーザー領域のみ(利用者が入れたアプリ)",
        (Mode::App, Lang::Ja) => "アプリ検査(選んだアプリ)",
        (Mode::Default, Lang::Ja) => "デフォルト(利用者のアプリ、見慣れない名前のシステムのアプリ、アプリの起動に使う Android 本体のファイル)",
        (Mode::Deep, Lang::Ja) => "ディープ(システムの領域をすべて)",
        (Mode::Quick, Lang::En) => "Quick (settings and permissions only)",
        (Mode::User, Lang::En) => "User apps only",
        (Mode::App, Lang::En) => "One app",
        (Mode::Default, Lang::En) => "Default (user apps, unfamiliar system apps, core files)",
        (Mode::Deep, Lang::En) => "Deep (everything in the system)",
    }
}

fn phase_label(p: &str, lang: Lang) -> &'static str {
    match (p, lang) {
        ("connect", Lang::Ja) => "Android に接続しています",
        ("checks", Lang::Ja) => "設定と権限を調べています",
        ("listing", Lang::Ja) => "調べるファイルの一覧を作っています",
        ("connect", Lang::En) => "Connecting to the Android",
        ("checks", Lang::En) => "Checking settings and permissions",
        ("listing", Lang::En) => "Listing files to scan",
        _ => "",
    }
}

pub fn eta_text(eta: Option<u64>, lang: Lang) -> String {
    match (eta, lang) {
        (None, Lang::Ja) => "残り時間を見積もっています".into(),
        (None, Lang::En) => "estimating time left".into(),
        (Some(s), Lang::Ja) if s >= 3600 => format!("残り 約 {}時間{:02}分", s / 3600, s % 3600 / 60),
        (Some(s), Lang::Ja) => format!("残り 約 {}分{:02}秒", s / 60, s % 60),
        (Some(s), Lang::En) if s >= 3600 => format!("about {}h {:02}m left", s / 3600, s % 3600 / 60),
        (Some(s), Lang::En) => format!("about {}m {:02}s left", s / 60, s % 60),
    }
}

fn print_report(rep: &Report, lang: Lang) {
    let d = |k: &str| rep.device.get(k).map(String::as_str).unwrap_or("");
    let ja = lang == Lang::Ja;
    if let Some(m) = Mode::parse(&rep.mode) {
        println!("{}: {}", if ja { "調べ方" } else { "Mode" }, mode_label(m, lang));
    }
    println!(
        "{} {}  Android {}  {} {}",
        d("ro.product.manufacturer"),
        d("ro.product.model"),
        d("ro.build.version.release"),
        if ja { "パッチ" } else { "patch" },
        d("ro.build.version.security_patch")
    );
    println!("  {}", d("ro.build.fingerprint"));
    if ja {
        println!("  アプリ: システム {} / 利用者 {}", d("packages_system"), d("packages_user"));
        println!(
            "  調べたファイル {}({} MB)、読めなかったファイル {}、定義 {} 件(ELF 向け {}、追加 {})、{:.0} 秒",
            rep.scanned_files,
            rep.scanned_bytes / 1_048_576,
            rep.skipped_files,
            rep.signatures,
            rep.signatures_elf,
            rep.signatures_extra,
            rep.seconds
        );
    } else {
        println!("  Apps: system {} / user {}", d("packages_system"), d("packages_user"));
        println!(
            "  scanned {} files ({} MB), unreadable {}, {} signatures (ELF {}, extra {}), {:.0} s",
            rep.scanned_files,
            rep.scanned_bytes / 1_048_576,
            rep.skipped_files,
            rep.signatures,
            rep.signatures_elf,
            rep.signatures_extra,
            rep.seconds
        );
    }
    for f in rep.sorted_findings() {
        if sp_scanner_core::advice::is_advice(f.code) {
            println!("[{}] {}", text::level(f.level, lang), text::finding(f.code, lang));
            print!("{}", text::advice_body(f, lang));
            continue;
        }
        println!("[{}] {}: {} {}", text::level(f.level, lang), text::finding(f.code, lang), f.subject, f.detail);
    }
    if rep.scanned_files == 0 {
        println!(
            "{}",
            if ja { "ファイルは抜き出していません(ClamAV では調べていません)。" } else { "No files were scanned with ClamAV." }
        );
    } else if !rep.findings.iter().any(|f| f.code == "malware") {
        println!(
            "{}",
            if ja { "既知のマルウェアは見つかりませんでした。定義にない新種は見つけられません。" } else { "No known malware was found. New malware not in the definitions cannot be detected." }
        );
    }
}

fn fail(e: &CheckError, lang: Lang) -> i32 {
    eprintln!("{} ({e})", text::error(e.code, lang));
    if e.code == "cancelled" {
        130
    } else {
        3
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut lang = Lang::from_env();
    if let Some(v) = args.iter().position(|a| a == "--lang").and_then(|i| args.get(i + 1)) {
        lang = Lang::from_code(v);
    }
    // 使い方と版は、何も実行せずに表示して終わる(未知の引数で build-db などを実行してしまわないため)
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        std::process::exit(0);
    }
    if args.iter().any(|a| a == "--version") {
        println!("sp-scanner {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    // Ctrl-C と SIGTERM は取り消しの合図にする(抜き出したファイルを消してから終える)
    unsafe {
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
    let code = match args.first().map(String::as_str) {
        Some("build-db" | "status" | "packages") if !only_lang_args(&args) => {
            eprintln!("{USAGE}");
            64
        }
        Some("build-db") => {
            let extra = sp_scanner_core::extra_db_dir();
            match clam::build_db(&sp_scanner_core::db_dir(), extra.as_deref()) {
                Ok(st) => {
                    let dir = sp_scanner_core::db_dir();
                    if lang == Lang::Ja {
                        println!("Android 向けの定義 {} 件、ELF 向けの定義 {} 件を {} に作りました", st.android, st.elf, dir.display());
                        match &extra {
                            Some(e) => println!("追加の定義({}): {} 件を読み込みました", e.display(), st.ext),
                            None => println!("追加の定義: 設定なし(SP_SCANNER_EXTRA_DB か extra_db= で指定できます)"),
                        }
                        for i in &st.ext_ignored {
                            eprintln!("無視した追加の定義: {i}");
                        }
                    } else {
                        println!("Wrote {} Android and {} ELF signatures to {}", st.android, st.elf, dir.display());
                        match &extra {
                            Some(e) => println!("Extra signatures ({}): {} loaded", e.display(), st.ext),
                            None => println!("Extra signatures: not configured (SP_SCANNER_EXTRA_DB or extra_db=)"),
                        }
                        for i in &st.ext_ignored {
                            eprintln!("ignored extra signature: {i}");
                        }
                    }
                    0
                }
                Err(e) => fail(&e, lang),
            }
        }
        Some("status") => {
            match device_state() {
                DeviceState::Ready { serial, model } => println!("ready\t{serial}\t{model}"),
                DeviceState::Unauthorized => println!("unauthorized"),
                DeviceState::Many => println!("many"),
                DeviceState::None => println!("none"),
            }
            0
        }
        Some("packages") => match scan::packages_for_picker() {
            Ok(v) => {
                for p in v {
                    println!("{}\t{}\t{}", p.name, if p.system { "system" } else { "user" }, p.installer);
                }
                0
            }
            Err(e) => fail(&e, lang),
        },
        Some("scan") => run_scan(&args, lang),
        _ => {
            eprintln!("{USAGE}");
            64
        }
    };
    std::process::exit(code);
}

/// 先頭の動詞のあとに、`--lang 値` のほかの引数がないか(build-db・status・packages は、ほかの引数を取らない)
fn only_lang_args(args: &[String]) -> bool {
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a != "--lang" || it.next().is_none() {
            return false;
        }
    }
    true
}

fn run_scan(args: &[String], lang: Lang) -> i32 {
    let mut mode = Mode::Default;
    let mut packages = Vec::new();
    let mut json = false;
    let mut zip = false;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--mode" => match it.next().and_then(|m| Mode::parse(m)) {
                Some(m) => mode = m,
                None => {
                    eprintln!("{USAGE}");
                    return 64;
                }
            },
            "--package" => packages.extend(it.next().cloned()),
            "--lang" => {
                it.next();
            }
            "--json" => json = true,
            // 大きな APK/jar の中のコードも 1 つずつ取り出して調べる(deep は常に調べる。時間が大きく延びる)
            "--zip" => zip = true,
            _ => {
                eprintln!("{USAGE}");
                return 64;
            }
        }
    }
    let tty = std::io::stderr().is_terminal();
    let mut last_line = Instant::now() - Duration::from_secs(10);
    let mut emit = |ev: Event| {
        let mut err = std::io::stderr();
        match ev {
            Event::Progress(p) if p.phase == "scan" => {
                // 端末なら 1 行を書き換え、そうでなければ 5 秒ごとに 1 行
                if !tty && last_line.elapsed().as_secs() < 5 && p.percent < 100 {
                    return;
                }
                last_line = Instant::now();
                let line = format!(
                    "{:3}%  {}/{} {}  {}/{} MB  {}",
                    p.percent,
                    p.done_files,
                    p.total_files,
                    if lang == Lang::Ja { "ファイル" } else { "files" },
                    p.done_bytes / 1_048_576,
                    p.total_bytes / 1_048_576,
                    eta_text(p.eta_secs, lang)
                );
                if tty {
                    let _ = write!(err, "\r\x1b[K{line}");
                    if p.percent >= 100 {
                        let _ = writeln!(err);
                    }
                } else {
                    let _ = writeln!(err, "{line}");
                }
            }
            Event::Progress(p) => {
                let _ = writeln!(err, "{}", phase_label(p.phase, lang));
            }
            Event::Device { model } => {
                let _ = writeln!(err, "Android: {model}");
            }
            Event::Found { package, signature, .. } => {
                let _ = write!(err, "{}", if tty { "\r\x1b[K" } else { "" });
                let _ = writeln!(err, "{}: {package} {signature}", text::level(Level::Danger, lang));
            }
        }
    };
    match scan::scan(mode, &packages, zip, &CANCEL, &mut emit) {
        Ok(rep) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                print_report(&rep, lang);
            }
            if rep.findings.iter().any(|f| f.code == "malware") {
                2
            } else {
                0
            }
        }
        Err(e) => {
            if tty {
                eprintln!();
            }
            fail(&e, lang)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::only_lang_args;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn verbs_without_arguments_take_only_lang() {
        assert!(only_lang_args(&v(&["build-db"])));
        assert!(only_lang_args(&v(&["build-db", "--lang", "ja"])));
        assert!(!only_lang_args(&v(&["build-db", "--bogus"])));
        assert!(!only_lang_args(&v(&["status", "--lang"])));
        assert!(!only_lang_args(&v(&["packages", "x"])));
    }
}
