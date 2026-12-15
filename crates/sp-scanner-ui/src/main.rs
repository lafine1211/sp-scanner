//! SP-Scannerの画面のアプリ(Cardputer ZERO、320x170)。
//!
//! 調べ方を選ぶ → 調べている(進み具合、推定の残り時間)→ 結果。調べる処理は別のスレッドで動かす。
//! 画面(/dev/fb0)に直接描き、キーボードの入力の装置を直接読む。microSD には何も書かない。

mod fb;
mod font;
mod input;
mod status;

use sp_scanner_core::adb::{device_state, DeviceState};
use sp_scanner_core::text::{self, Lang};
use sp_scanner_core::{scan, Event, Level, Mode, Progress, Report};
use fb::{Canvas, Color, Framebuffer};
use font::Font;
use input::{Key, Keyboard};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const W: i32 = 320;
const H: i32 = 170;
const BAR_H: i32 = 20;
const KEYS_Y: i32 = 152;

const BG: Color = Color::hex(0x101014);
const TEXT: Color = Color::hex(0xe6e6e6);
const GREY: Color = Color::hex(0x8a8a8a);
const LINE: Color = Color::hex(0x3d3d3d);
const GREEN: Color = Color::hex(0x63e2b7);
const SEL: Color = Color::hex(0x1f5f46);
const ORANGE: Color = Color::hex(0xf2c97d);
const RED: Color = Color::hex(0xe88080);
const PANEL: Color = Color::hex(0x2a2a30);

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn t(key: &str, lang: Lang) -> &'static str {
    let (ja, en) = match key {
        "title" => ("SP-Scanner", "SP-Scanner"),
        "dev.none" => ("Android 未接続", "No Android"),
        "dev.unauthorized" => ("USB デバッグの許可待ち", "Allow USB debugging"),
        "dev.many" => ("Android が 2 台以上", "2+ Androids"),
        "mode.quick" => ("クイック", "Quick"),
        "mode.user" => ("ユーザー領域のみ", "User apps only"),
        "mode.app" => ("アプリ検査", "One app"),
        "mode.default" => ("デフォルト", "Default"),
        "mode.deep" => ("ディープ", "Deep"),
        "desc.quick" => ("設定と権限だけ。ファイルは調べない(数秒)", "Settings and permissions only"),
        "desc.user" => ("利用者が入れたアプリを ClamAV で調べる", "Scan user-installed apps"),
        "desc.app" => ("選んだアプリと、その権限を調べる", "Scan one app and its permissions"),
        "desc.default" => ("利用者と見慣れないシステムのアプリ、Android 本体", "User apps, unfamiliar system apps, core"),
        "desc.deep" => ("システムの領域をすべて(時間がかかる)", "Everything in the system (slow)"),
        "keys.menu" => ("↑↓ 選ぶ  Enter 始める  ESC 長押しで閉じる", "↑↓ select  Enter start  hold ESC quit"),
        "keys.apps" => ("↑↓ 選ぶ  英字 頭文字へ  Enter 調べる  ESC 戻る", "↑↓ select  A-Z jump  Enter scan  ESC back"),
        "keys.running" => ("ESC 長押しで取り消す", "Hold ESC to cancel"),
        "keys.result" => ("↑↓ 送る  ESC 戻る", "↑↓ scroll  ESC back"),
        "apps.loading" => ("アプリの一覧を読み込んでいます", "Loading apps"),
        "apps.none" => ("アプリがありません", "No apps"),
        "phase.connect" => ("Android に接続しています", "Connecting to the Android"),
        "phase.checks" => ("設定と権限を調べています", "Checking settings and permissions"),
        "phase.listing" => ("調べるファイルの一覧を作っています", "Listing files to scan"),
        "phase.scan" => ("ファイルを調べています", "Scanning files"),
        "phase.cancel" => ("取り消しています", "Cancelling"),
        "eta.estimating" => ("残り時間を見積もっています", "Estimating time left"),
        "elapsed" => ("経過 ", "Elapsed "),
        "prep" => ("準備 ", "Preparing "),
        "files" => ("ファイル", "files"),
        "found" => ("定義に当たったファイル ", "Signature matches "),
        "sum.danger" => ("危険 ", "Danger "),
        "sum.warn" => ("注意 ", "Warn "),
        "sum.info" => ("確認 ", "Check "),
        "result.clean" => ("ClamAV の Android 向けの定義に当たったファイルはありません", "No file matched a ClamAV Android signature"),
        "result.noscan" => ("ファイルは調べていません(クイック)", "No files were scanned (Quick)"),
        "result.hit" => ("ClamAV の定義に当たったファイルがあります", "Some files matched ClamAV signatures"),
        "no_keyboard" => ("キーボードが見つかりません", "No keyboard found"),
        "menu.help" => ("つなぎ方", "How to connect"),
        "desc.help" => ("Android を USB でつなぐ手順", "Steps to connect an Android by USB"),
        "keys.help" => ("↑↓ 送る  ESC 戻る", "↑↓ scroll  ESC back"),
        "menu.info" => ("端末の情報", "Device info"),
        "menu.sigs" => ("定義", "Signatures"),
        "menu.lang" => ("言語: 日本語", "Language: English"),
        "desc.info" => ("Android のビルドとアプリの数を見る(調べない)", "Show the build and app counts"),
        "desc.sigs" => ("定義の件数と日付を見る。作り直す", "Signature count and date. Rebuild"),
        "desc.lang" => ("Enter で English に切り替える", "Enter to switch to 日本語"),
        "keys.info" => ("↑↓ 送る  ESC 戻る", "↑↓ scroll  ESC back"),
        "keys.sigs" => ("Enter 更新して作り直す  R 作り直すだけ  ESC 戻る", "Enter update+rebuild  R rebuild  ESC back"),
        "keys.password" => ("Enter 更新する  ESC やめる", "Enter update  ESC cancel"),
        "pw.title" => ("ClamAV の定義を更新するには、本体の利用者のパスワードが要ります", "Updating ClamAV needs your password"),
        "pw.label" => ("パスワード", "Password"),
        "sigs.updating" => ("ClamAV の定義を更新しています", "Updating ClamAV"),
        "info.loading" => ("端末の情報を読んでいます", "Reading device info"),
        "info.manufacturer" => ("メーカー", "Maker"),
        "info.model" => ("機種", "Model"),
        "info.android" => ("Android", "Android"),
        "info.patch" => ("セキュリティパッチ", "Security patch"),
        "info.tags" => ("ビルドの署名", "Build keys"),
        "info.type" => ("ビルドの種類", "Build type"),
        "info.vb" => ("起動時の検証", "Verified boot"),
        "info.locked" => ("ブートローダー", "Bootloader"),
        "info.abi" => ("CPU", "CPU"),
        "info.apps_system" => ("システムのアプリ", "System apps"),
        "info.apps_user" => ("利用者のアプリ", "User apps"),
        "info.serial" => ("シリアル番号", "Serial"),
        "info.fingerprint" => ("ビルド", "Build"),
        "info.lock_on" => ("ロック", "locked"),
        "info.lock_off" => ("ロック解除", "unlocked"),
        "sigs.count" => ("Android 向けの定義", "Android signatures"),
        "sigs.none" => ("まだ作っていません。Enter で作ります", "Not built yet. Press Enter"),
        "sigs.clamav" => ("元にした ClamAV の定義", "ClamAV database"),
        "sigs.update" => ("Enter で ClamAV の定義を取ってきて(ネットが要ります)、Android 向けの定義を作り直します", "Enter downloads ClamAV signatures (needs network) and rebuilds"),
        "sigs.building" => ("定義を作っています", "Building signatures"),
        "sigs.built" => ("定義を作りました: ", "Signatures built: "),
        "sigs.unit" => (" 件", ""),
        "sigs.extra" => ("追加 ", "extra "),
        "sigs.elf" => ("ELF 向け ", "ELF "),
        _ => ("", ""),
    };
    if lang == Lang::Ja {
        ja
    } else {
        en
    }
}

fn eta_text(eta: Option<u64>, lang: Lang) -> String {
    match (eta, lang) {
        (None, _) => t("eta.estimating", lang).into(),
        (Some(s), Lang::Ja) if s >= 3600 => format!("残り 約 {}時間{:02}分", s / 3600, s % 3600 / 60),
        (Some(s), Lang::Ja) => format!("残り 約 {}分{:02}秒", s / 60, s % 60),
        (Some(s), Lang::En) if s >= 3600 => format!("about {}h {:02}m left", s / 3600, s % 3600 / 60),
        (Some(s), Lang::En) => format!("about {}m {:02}s left", s / 60, s % 60),
    }
}

/// 利用者の設定ファイル(言語の切り替えを覚える)。
fn user_config() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config/sp-scanner/sp-scanner.conf"))
}

/// 言語は、利用者の設定ファイル、/etc/sp-scanner.conf の順に language=ja|en を探す。なければ日本語。
fn config_lang() -> Lang {
    let read = |p: &std::path::Path| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.trim().strip_prefix("language=").map(|v| Lang::from_code(v.trim()))))
    };
    user_config()
        .and_then(|p| read(&p))
        .or_else(|| read(std::path::Path::new("/etc/sp-scanner.conf")))
        .unwrap_or(Lang::Ja)
}

/// 切り替えた言語を覚える(microSD に書くのは、切り替えたときの 1 行だけ)。
fn save_lang(lang: Lang) {
    let Some(p) = user_config() else { return };
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // extra_db= など、ほかの行は残す
    let mut text: String = std::fs::read_to_string(&p)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().starts_with("language="))
        .map(|l| format!("{l}\n"))
        .collect();
    text.push_str(&format!("language={}\n", if lang == Lang::Ja { "ja" } else { "en" }));
    let _ = std::fs::write(&p, text);
}

/// つなぎ方の手順。
const HELP_JA: [&str; 7] = [
    "1. Android の「設定」→「デバイス情報」→「ビルド番号」を 7 回たたき、開発者向けオプションを出します。",
    "2. 開発者向けオプションで「USB デバッグ」をオンにします。",
    "3. Cardputer ZERO の左側の USB Switch を Host 側(右/下)にします。",
    "4. Android を、データを通す USB ケーブルで、本体の左側の USB-A につなぎます。右側の USB-C(充電にも使う口)ではつながりません。",
    "5. Android に「USB デバッグを許可しますか」と出たら、許可します。",
    "6. 上の帯に機種名が緑で出たら、準備ができています。",
    "7. 調べ終わるまで、Android は機内モードにしておくと安全です(調べるのに通信は要りません)。",
];
const HELP_EN: [&str; 7] = [
    "1. On the Android, open Settings > About phone and tap Build number 7 times to show Developer options.",
    "2. In Developer options, turn on USB debugging.",
    "3. Set the USB Switch on the left side of the Cardputer ZERO to Host (right / down).",
    "4. Connect the Android with a data USB cable to the USB-A port on the left side. The right-side USB-C (also used for charging) does not work.",
    "5. When the Android asks to allow USB debugging, allow it.",
    "6. When the model name shows in green at the top, you are ready.",
    "7. Keep the Android in airplane mode until the check ends (no network is needed).",
];

/// 端末の情報の画面に並べる項目(見出しの鍵、getprop の名前)。
const INFO_KEYS: [(&str, &str); 13] = [
    ("info.manufacturer", "ro.product.manufacturer"),
    ("info.model", "ro.product.model"),
    ("info.android", "ro.build.version.release"),
    ("info.patch", "ro.build.version.security_patch"),
    ("info.tags", "ro.build.tags"),
    ("info.type", "ro.build.type"),
    ("info.vb", "ro.boot.verifiedbootstate"),
    ("info.locked", "ro.boot.flash.locked"),
    ("info.abi", "ro.product.cpu.abi"),
    ("info.apps_system", "packages_system"),
    ("info.apps_user", "packages_user"),
    ("info.serial", "serial"),
    ("info.fingerprint", "ro.build.fingerprint"),
];

/// 調べ方を選ぶ画面の項目。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Scan(Mode),
    Help,
    Info,
    Sigs,
    Lang,
}

const ITEMS: [Item; 9] = [
    Item::Scan(Mode::Quick),
    Item::Scan(Mode::User),
    Item::Scan(Mode::App),
    Item::Scan(Mode::Default),
    Item::Scan(Mode::Deep),
    Item::Help,
    Item::Info,
    Item::Sigs,
    Item::Lang,
];
const MENU_ROWS: usize = 5;

impl Item {
    fn label(self, lang: Lang) -> &'static str {
        match self {
            Item::Scan(m) => t(&format!("mode.{}", m.name()), lang),
            Item::Help => t("menu.help", lang),
            Item::Info => t("menu.info", lang),
            Item::Sigs => t("menu.sigs", lang),
            Item::Lang => t("menu.lang", lang),
        }
    }

    fn desc(self, lang: Lang) -> &'static str {
        match self {
            Item::Scan(m) => t(&format!("desc.{}", m.name()), lang),
            Item::Help => t("desc.help", lang),
            Item::Info => t("desc.info", lang),
            Item::Sigs => t("desc.sigs", lang),
            Item::Lang => t("desc.lang", lang),
        }
    }
}

/// Wi-Fi のアンテナ(4 本の棒)。強さに応じて塗る。つながっていなければ灰色の枠だけ。
fn draw_wifi(cv: &mut Canvas, x: i32, y: i32, strength: Option<u32>) {
    let bars = match strength {
        None => 0,
        Some(q) if q >= 75 => 4,
        Some(q) if q >= 50 => 3,
        Some(q) if q >= 25 => 2,
        Some(_) => 1,
    };
    for i in 0..4 {
        let h = 3 + i * 3;
        let bx = x + i * 4;
        let by = y + 12 - h;
        if i < bars {
            cv.fill(bx, by, 3, h, TEXT);
        } else {
            cv.fill(bx, by, 3, h, LINE);
        }
    }
}

/// 電池の形(枠と、残量のぶんの塗り)。充電中は緑、15% 以下で充電していなければ赤。
fn draw_battery(cv: &mut Canvas, x: i32, y: i32, pct: u32, charging: bool) {
    let (w, h) = (18, 10);
    let color = if charging {
        GREEN
    } else if pct <= 15 {
        RED
    } else {
        TEXT
    };
    // 枠
    cv.fill(x, y, w, 1, GREY);
    cv.fill(x, y + h - 1, w, 1, GREY);
    cv.fill(x, y, 1, h, GREY);
    cv.fill(x + w - 1, y, 1, h, GREY);
    cv.fill(x + w, y + 3, 2, h - 6, GREY);
    // 中身
    let inner = ((w - 4) as u32 * pct.min(100) / 100) as i32;
    if inner > 0 {
        cv.fill(x + 2, y + 2, inner, h - 4, color);
    }
}

/// 幅 `max_w` に収まるよう、文字列を最大 `lines` 行に折り返す。
fn wrap(f: &mut Font, text: &str, size: u32, max_w: i32, lines: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start < chars.len() && out.len() < lines {
        let mut end = start + 1;
        while end < chars.len() && f.width(&chars[start..=end].iter().collect::<String>(), size) <= max_w {
            end += 1;
        }
        out.push(chars[start..end].iter().collect());
        start = end;
    }
    out
}

/// 調べるスレッドからの知らせ。
enum Msg {
    Status(DeviceState),
    Packages(Result<Vec<(String, bool)>, String>),
    Scan(Event),
    Done(Box<Result<Report, sp_scanner_core::CheckError>>),
    Info(Result<std::collections::BTreeMap<String, String>, String>),
    Built(Result<(u64, u64), String>),
    /// パスワードなしで更新できなかった(パスワードを聞く)
    NeedPassword,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Screen {
    Menu,
    Apps,
    Running,
    Result,
    Info,
    Sigs,
    Help,
    Password,
}

struct App {
    lang: Lang,
    screen: Screen,
    menu_sel: usize,
    menu_top: usize,
    info: Option<std::collections::BTreeMap<String, String>>,
    info_top: usize,
    building: bool,
    password: String,
    apps: Vec<(String, bool)>,
    apps_loading: bool,
    app_sel: usize,
    app_top: usize,
    dev: DeviceState,
    status_pending: bool,
    last_status: Instant,
    mode: Mode,
    scanning: bool,
    cancel: Arc<AtomicBool>,
    progress: Progress,
    scan_started: Instant,
    found: usize,
    report: Option<Report>,
    result_sel: usize,
    result_top: usize,
    toast: Option<(String, Color, Instant)>,
    /// 本体の電池と Wi-Fi(5 秒ごとに読む)
    status: status::Status,
    last_power: Instant,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    dirty: bool,
}

impl App {
    fn new(lang: Lang) -> App {
        let (tx, rx) = channel();
        App {
            lang,
            screen: Screen::Menu,
            menu_sel: 3,
            menu_top: 0,
            info: None,
            info_top: 0,
            building: false,
            password: String::new(),
            apps: vec![],
            apps_loading: false,
            app_sel: 0,
            app_top: 0,
            dev: DeviceState::None,
            status_pending: false,
            last_status: Instant::now() - Duration::from_secs(60),
            mode: Mode::Default,
            scanning: false,
            cancel: Arc::new(AtomicBool::new(false)),
            progress: Progress::default(),
            scan_started: Instant::now(),
            found: 0,
            report: None,
            result_sel: 0,
            result_top: 0,
            toast: None,
            status: status::read(),
            last_power: Instant::now(),
            tx,
            rx,
            dirty: true,
        }
    }

    fn toast(&mut self, text: impl Into<String>, color: Color) {
        self.toast = Some((text.into(), color, Instant::now()));
        self.dirty = true;
    }

    fn request_status(&mut self) {
        if self.status_pending || self.scanning {
            return;
        }
        self.status_pending = true;
        self.last_status = Instant::now();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Status(device_state()));
        });
    }

    fn load_apps(&mut self) {
        self.apps_loading = true;
        self.apps.clear();
        self.app_sel = 0;
        self.app_top = 0;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let r = scan::packages_for_picker()
                .map(|v| v.into_iter().map(|p| (p.name, p.system)).collect())
                .map_err(|e| e.code.to_string());
            let _ = tx.send(Msg::Packages(r));
        });
    }

    fn start_scan(&mut self, mode: Mode, packages: Vec<String>) {
        self.mode = mode;
        self.scanning = true;
        self.found = 0;
        self.progress = Progress { phase: "connect", ..Default::default() };
        self.scan_started = Instant::now();
        self.cancel = Arc::new(AtomicBool::new(false));
        self.screen = Screen::Running;
        self.dirty = true;
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            let mut emit = move |ev: Event| {
                let _ = tx2.send(Msg::Scan(ev));
            };
            let r = scan::scan(mode, &packages, false, &cancel, &mut emit);
            let _ = tx.send(Msg::Done(Box::new(r)));
        });
    }

    fn handle(&mut self, m: Msg) {
        self.dirty = true;
        match m {
            Msg::Status(s) => {
                self.status_pending = false;
                self.dev = s;
            }
            Msg::Packages(Ok(v)) => {
                self.apps_loading = false;
                self.apps = v;
            }
            Msg::Packages(Err(code)) => {
                self.apps_loading = false;
                self.screen = Screen::Menu;
                self.toast(text::error(&code, self.lang), RED);
            }
            Msg::Scan(Event::Device { model }) => {
                self.dev = DeviceState::Ready { serial: String::new(), model };
            }
            Msg::Scan(Event::Progress(mut p)) => {
                if self.progress.phase != "cancel" {
                    // 見積もりが変わっても、画面の % は前より下げない
                    if p.phase == "scan" && self.progress.phase == "scan" {
                        p.percent = p.percent.max(self.progress.percent);
                    }
                    self.progress = p;
                }
            }
            Msg::Scan(Event::Found { .. }) => self.found += 1,
            Msg::Info(Ok(info)) => self.info = Some(info),
            Msg::Info(Err(code)) => {
                self.screen = Screen::Menu;
                self.toast(text::error(&code, self.lang), RED);
            }
            Msg::NeedPassword => {
                self.building = false;
                self.password.clear();
                self.screen = Screen::Password;
            }
            Msg::Built(r) => {
                self.building = false;
                match r {
                    Ok((n, ext)) => {
                        let unit = t("sigs.unit", self.lang);
                        let msg = if ext > 0 {
                            format!("{}{n}{unit} + {}{ext}{unit}", t("sigs.built", self.lang), t("sigs.extra", self.lang))
                        } else {
                            format!("{}{n}{unit}", t("sigs.built", self.lang))
                        };
                        self.toast(msg, GREEN)
                    }
                    Err(code) => self.toast(text::error(&code, self.lang), RED),
                }
            }
            Msg::Done(r) => {
                self.scanning = false;
                match *r {
                    Ok(rep) => {
                        self.report = Some(rep);
                        self.result_sel = 0;
                        self.result_top = 0;
                        self.screen = Screen::Result;
                    }
                    Err(e) => {
                        self.screen = Screen::Menu;
                        let color = if e.code == "cancelled" { ORANGE } else { RED };
                        self.toast(text::error(e.code, self.lang), color);
                        self.last_status = Instant::now() - Duration::from_secs(60);
                    }
                }
            }
        }
    }

    /// true を返したら、アプリを閉じる。
    fn key(&mut self, k: Key) -> bool {
        self.dirty = true;
        let up = matches!(k, Key::Up | Key::Char('f'));
        let down = matches!(k, Key::Down | Key::Char('x'));
        match self.screen {
            Screen::Running => {
                if k == Key::LongEsc && self.scanning {
                    self.cancel.store(true, Ordering::SeqCst);
                    self.progress = Progress { phase: "cancel", ..self.progress.clone() };
                } else if k == Key::Esc {
                    self.toast(t("keys.running", self.lang), GREY);
                }
            }
            Screen::Menu => match k {
                Key::LongEsc => return true,
                _ if up => self.menu_sel = (self.menu_sel + ITEMS.len() - 1) % ITEMS.len(),
                _ if down => self.menu_sel = (self.menu_sel + 1) % ITEMS.len(),
                Key::Enter => match ITEMS[self.menu_sel] {
                    Item::Scan(Mode::App) => {
                        self.screen = Screen::Apps;
                        self.load_apps();
                    }
                    Item::Scan(mode) => self.start_scan(mode, vec![]),
                    Item::Info => {
                        self.screen = Screen::Info;
                        self.info = None;
                        self.info_top = 0;
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send(Msg::Info(scan::device_info().map_err(|e| e.code.to_string())));
                        });
                    }
                    Item::Sigs => self.screen = Screen::Sigs,
                    Item::Help => {
                        self.screen = Screen::Help;
                        self.info_top = 0;
                    }
                    Item::Lang => {
                        self.lang = if self.lang == Lang::Ja { Lang::En } else { Lang::Ja };
                        save_lang(self.lang);
                    }
                },
                _ => {}
            },
            Screen::Info => match k {
                Key::Esc | Key::LongEsc => self.screen = Screen::Menu,
                _ if up => self.info_top = self.info_top.saturating_sub(1),
                _ if down => self.info_top = (self.info_top + 1).min(INFO_KEYS.len().saturating_sub(6)),
                _ => {}
            },
            Screen::Help => match k {
                Key::Esc | Key::LongEsc => self.screen = Screen::Menu,
                _ if up => self.info_top = self.info_top.saturating_sub(1),
                _ if down => self.info_top += 1,
                _ => {}
            },
            Screen::Sigs => match k {
                Key::Esc | Key::LongEsc => self.screen = Screen::Menu,
                Key::Enter if !self.building => self.rebuild(true, None),
                Key::Char('r') | Key::Char('R') if !self.building => self.rebuild(false, None),
                _ => {}
            },
            Screen::Password => match k {
                Key::Esc | Key::LongEsc => {
                    self.wipe_password();
                    self.screen = Screen::Sigs;
                }
                Key::Backspace => {
                    self.password.pop();
                }
                Key::Char(c) => self.password.push(c),
                Key::Enter if !self.password.is_empty() => {
                    let pw = std::mem::take(&mut self.password);
                    self.screen = Screen::Sigs;
                    self.rebuild(true, Some(pw));
                }
                _ => {}
            },
            Screen::Apps => {
                let n = self.apps.len();
                match k {
                    Key::Esc | Key::LongEsc => self.screen = Screen::Menu,
                    _ if self.apps_loading || n == 0 => {}
                    Key::Up => self.app_sel = (self.app_sel + n - 1) % n,
                    Key::Down => self.app_sel = (self.app_sel + 1) % n,
                    Key::Enter => {
                        let name = self.apps[self.app_sel].0.clone();
                        self.start_scan(Mode::App, vec![name]);
                    }
                    Key::Char(c) if c.is_ascii_alphabetic() => {
                        // パッケージ名は「com.」などで始まるので、最後の「.」のあとの頭文字で探す
                        let c = c.to_ascii_lowercase();
                        let starts = |i: usize| {
                            let name = &self.apps[i].0;
                            name.rsplit('.').next().and_then(|s| s.chars().next()).map(|h| h.to_ascii_lowercase()) == Some(c)
                        };
                        let from = if starts(self.app_sel) { self.app_sel + 1 } else { 0 };
                        if let Some(i) = (0..n).map(|k| (from + k) % n).find(|&i| starts(i)) {
                            self.app_sel = i;
                        }
                    }
                    _ => {}
                }
            }
            Screen::Result => {
                let n = self.result_rows();
                match k {
                    Key::Esc | Key::LongEsc => {
                        self.screen = Screen::Menu;
                        self.last_status = Instant::now() - Duration::from_secs(60);
                    }
                    _ if up => self.result_sel = self.result_sel.saturating_sub(1),
                    _ if down => self.result_sel = (self.result_sel + 1).min(n.saturating_sub(1)),
                    _ => {}
                }
            }
        }
        false
    }

    fn result_rows(&self) -> usize {
        self.report.as_ref().map(|r| r.findings.len() + 1).unwrap_or(1)
    }

    fn draw(&mut self, cv: &mut Canvas, f: &mut Font, fb: &mut Font) {
        cv.fill(0, 0, W, H, BG);
        let lang = self.lang;
        // 上の帯:題と、Android の状態
        let mut title = t("title", lang).to_string();
        match self.screen {
            Screen::Running | Screen::Result => title = format!("{} / {}", title, t(&format!("mode.{}", self.mode.name()), lang)),
            Screen::Info => title = format!("{} / {}", title, t("menu.info", lang)),
            Screen::Sigs => title = format!("{} / {}", title, t("menu.sigs", lang)),
            Screen::Help => title = format!("{} / {}", title, t("menu.help", lang)),
            Screen::Password => title = format!("{} / {}", title, t("menu.sigs", lang)),
            _ => {}
        }
        fb.draw(cv, 6, 2, &title, 14, TEXT, 150);
        // 右端:Wi-Fi のアンテナ、電池、残量
        let mut x = W - 4;
        if let Some((pct, charging)) = self.status.battery {
            let label = format!("{pct}%");
            let lw = f.width(&label, 12);
            x -= lw;
            let low = !charging && pct <= 15;
            f.draw(cv, x, 4, &label, 12, if low { RED } else { TEXT }, lw + 2);
            x -= 24;
            draw_battery(cv, x, 5, pct, charging);
        }
        if self.status.wifi_present {
            x -= 18;
            draw_wifi(cv, x, 4, self.status.wifi);
        }
        let dev_right = x - 6;
        let (dev, color) = match &self.dev {
            DeviceState::Ready { model, .. } => (if model.is_empty() { "Android".to_string() } else { model.clone() }, GREEN),
            DeviceState::Unauthorized => (t("dev.unauthorized", lang).to_string(), ORANGE),
            DeviceState::Many => (t("dev.many", lang).to_string(), ORANGE),
            DeviceState::None => (t("dev.none", lang).to_string(), GREY),
        };
        let dw = f.width(&dev, 12).min(100);
        f.draw(cv, dev_right - dw, 4, &dev, 12, color, 100);
        cv.fill(0, BAR_H, W, 1, LINE);

        match self.screen {
            Screen::Menu => {
                if self.menu_sel < self.menu_top {
                    self.menu_top = self.menu_sel;
                }
                if self.menu_sel >= self.menu_top + MENU_ROWS {
                    self.menu_top = self.menu_sel + 1 - MENU_ROWS;
                }
                for r in 0..MENU_ROWS {
                    let i = self.menu_top + r;
                    let y = 23 + r as i32 * 22;
                    if i == self.menu_sel {
                        cv.round_rect(4, y, W - 14, 21, 4, SEL);
                    }
                    let color = if matches!(ITEMS[i], Item::Scan(_)) { TEXT } else { GREEN };
                    fb.draw(cv, 10, y + 2, ITEMS[i].label(lang), 14, color, W - 26);
                }
                // 一覧の位置(右端の細い帯)
                let track = MENU_ROWS as i32 * 22 - 2;
                let knob = track * MENU_ROWS as i32 / ITEMS.len() as i32;
                let pos = (track - knob) * self.menu_top as i32 / (ITEMS.len() - MENU_ROWS) as i32;
                cv.fill(W - 6, 24, 2, track, LINE);
                cv.fill(W - 6, 24 + pos, 2, knob, GREY);
                f.draw(cv, 6, 135, ITEMS[self.menu_sel].desc(lang), 12, GREY, W - 12);
                f.draw(cv, 6, KEYS_Y + 1, t("keys.menu", lang), 12, GREY, W - 12);
            }
            Screen::Info => self.draw_info(cv, f),
            Screen::Sigs => self.draw_sigs(cv, f),
            Screen::Help => self.draw_help(cv, f),
            Screen::Password => self.draw_password(cv, f),
            Screen::Apps => {
                let n = self.apps.len();
                if self.app_sel < self.app_top {
                    self.app_top = self.app_sel;
                }
                if self.app_sel >= self.app_top + 6 {
                    self.app_top = self.app_sel + 1 - 6;
                }
                if self.apps_loading || n == 0 {
                    let msg = if self.apps_loading { t("apps.loading", lang) } else { t("apps.none", lang) };
                    f.draw(cv, 10, 26, msg, 12, GREY, W - 20);
                }
                for r in 0..6 {
                    let i = self.app_top + r;
                    if self.apps_loading || i >= n {
                        break;
                    }
                    let y = 23 + r as i32 * 21;
                    if i == self.app_sel {
                        cv.round_rect(4, y, W - 8, 20, 4, SEL);
                    }
                    let (name, system) = &self.apps[i];
                    let label = if *system { format!("[S] {name}") } else { name.clone() };
                    f.draw(cv, 10, y + 3, &label, 12, if *system { GREY } else { TEXT }, W - 20);
                }
                f.draw(cv, 6, KEYS_Y + 1, t("keys.apps", lang), 12, GREY, W - 12);
            }
            Screen::Running => {
                let p = self.progress.clone();
                fb.draw(cv, 6, 28, t(&format!("phase.{}", p.phase), lang), 14, TEXT, W - 12);
                // 準備の段階(接続、設定と権限、ファイルの一覧)は、何段階目かで帯を少し進める
                let prep_step = match p.phase {
                    "connect" => Some(1),
                    "checks" => Some(2),
                    "listing" => Some(3),
                    _ => None,
                };
                let percent = match prep_step {
                    Some(n) => n * 2,
                    None => p.percent,
                };
                cv.round_rect(6, 54, W - 12, 14, 4, LINE);
                let filled = ((W - 12) as u32 * percent / 100) as i32;
                if filled > 0 {
                    cv.round_rect(6, 54, filled.max(8), 14, 4, GREEN);
                }
                let secs = self.scan_started.elapsed().as_secs();
                let elapsed = format!("{}{}:{:02}", t("elapsed", lang), secs / 60, secs % 60);
                let ew = f.width(&elapsed, 12);
                f.draw(cv, W - 6 - ew, 118, &elapsed, 12, GREY, ew + 2);
                if let Some(n) = prep_step {
                    fb.draw(cv, 6, 76, &format!("{}{n}/3", t("prep", lang)), 14, TEXT, W - 12);
                }
                if prep_step.is_none() && p.total_files > 0 {
                    let line = format!("{}%   {}", p.percent, eta_text(p.eta_secs, lang));
                    fb.draw(cv, 6, 76, &line, 14, TEXT, W - 12);
                    let counts = format!(
                        "{} / {} {}   {} / {} MB",
                        p.done_files,
                        p.total_files,
                        t("files", lang),
                        p.done_bytes / 1_048_576,
                        p.total_bytes / 1_048_576
                    );
                    f.draw(cv, 6, 99, &counts, 12, GREY, W - 12);
                }
                let found = format!("{}{}", t("found", lang), self.found);
                f.draw(cv, 6, 118, &found, 12, if self.found > 0 { RED } else { GREY }, W - 12);
                f.draw(cv, 6, KEYS_Y + 1, t("keys.running", lang), 12, GREY, W - 12);
            }
            Screen::Result => self.draw_result(cv, f, fb),
        }
        // 通知(4 秒)
        if let Some((msg, color, at)) = self.toast.clone() {
            if at.elapsed() < Duration::from_secs(4) {
                cv.round_rect(8, 100, W - 16, 44, 6, PANEL);
                for (k, l) in wrap(f, &msg, 12, W - 32, 2).iter().enumerate() {
                    f.draw(cv, 16, 106 + k as i32 * 16, l, 12, color, W - 32);
                }
            } else {
                self.toast = None;
            }
        }
    }

    fn draw_info(&mut self, cv: &mut Canvas, f: &mut Font) {
        let lang = self.lang;
        let Some(info) = self.info.as_ref() else {
            f.draw(cv, 10, 28, t("info.loading", lang), 12, GREY, W - 20);
            f.draw(cv, 6, KEYS_Y + 1, t("keys.info", lang), 12, GREY, W - 12);
            return;
        };
        let get = |k: &str| info.get(k).cloned().unwrap_or_default();
        for r in 0..6 {
            let Some((label, key)) = INFO_KEYS.get(self.info_top + r) else { break };
            let y = 24 + r as i32 * 21;
            let mut value = get(key);
            if *key == "ro.build.version.release" {
                value = format!("{value} (SDK {})", get("ro.build.version.sdk"));
            }
            if *key == "ro.boot.flash.locked" {
                value = match value.as_str() {
                    "1" => t("info.lock_on", lang).into(),
                    "0" => t("info.lock_off", lang).into(),
                    _ => value,
                };
            }
            // 気をつける値は色を変える(試験用の鍵、検証が green でない、ロック解除)
            let warn = (*key == "ro.build.tags" && !value.is_empty() && !value.contains("release-keys"))
                || (*key == "ro.boot.verifiedbootstate" && !value.is_empty() && value != "green")
                || (*key == "ro.boot.flash.locked" && value == t("info.lock_off", lang));
            f.draw(cv, 8, y + 3, t(label, lang), 12, GREY, 120);
            f.draw(cv, 132, y + 3, if value.is_empty() { "-" } else { &value }, 12, if warn { ORANGE } else { TEXT }, W - 140);
        }
        f.draw(cv, 6, KEYS_Y + 1, t("keys.info", lang), 12, GREY, W - 12);
    }

    /// パスワードを消す(メモリの上の文字を 0 で上書きしてから捨てる)。
    fn wipe_password(&mut self) {
        let mut v = std::mem::take(&mut self.password).into_bytes();
        v.iter_mut().for_each(|b| *b = 0);
    }

    /// `update` なら ClamAV の定義を更新してから、Android 向けの定義を作り直す。
    /// パスワードなしで更新できなければ、パスワードを聞く画面にする。
    fn rebuild(&mut self, update: bool, password: Option<String>) {
        self.building = true;
        let msg = if update { t("sigs.updating", self.lang) } else { t("sigs.building", self.lang) };
        self.toast(msg, GREY);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            if update {
                let r = sp_scanner_core::clam::update_clamav(password.as_deref());
                if let Some(pw) = password {
                    let mut v = pw.into_bytes();
                    v.iter_mut().for_each(|b| *b = 0);
                }
                match r {
                    Err(e) if e.code == "need_password" => {
                        let _ = tx.send(Msg::NeedPassword);
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Built(Err(e.code.to_string())));
                        return;
                    }
                    Ok(()) => {}
                }
            }
            let extra = sp_scanner_core::extra_db_dir();
            let r = sp_scanner_core::clam::build_db(&sp_scanner_core::db_dir(), extra.as_deref())
                .map(|st| (st.android + st.elf, st.ext))
                .map_err(|e| e.code.to_string());
            let _ = tx.send(Msg::Built(r));
        });
    }

    fn draw_password(&mut self, cv: &mut Canvas, f: &mut Font) {
        let lang = self.lang;
        for (k, l) in wrap(f, t("pw.title", lang), 12, W - 16, 2).iter().enumerate() {
            f.draw(cv, 8, 28 + k as i32 * 15, l, 12, TEXT, W - 16);
        }
        f.draw(cv, 8, 72, t("pw.label", lang), 12, GREY, W - 16);
        cv.round_rect(6, 90, W - 12, 24, 4, PANEL);
        let dots: String = "●".repeat(self.password.chars().count().min(24));
        f.draw(cv, 12, 95, &format!("{dots}_"), 12, TEXT, W - 24);
        f.draw(cv, 6, KEYS_Y + 1, t("keys.password", lang), 12, GREY, W - 12);
    }

    fn draw_help(&mut self, cv: &mut Canvas, f: &mut Font) {
        let lang = self.lang;
        let steps = if lang == Lang::Ja { HELP_JA } else { HELP_EN };
        // 手順を折り返して行に並べ、↑↓ で 1 行ずつ送る
        let mut lines: Vec<(String, bool)> = Vec::new();
        for s in steps {
            for (k, l) in wrap(f, s, 12, W - 20, 4).into_iter().enumerate() {
                lines.push((l, k == 0));
            }
        }
        let rows = 8;
        self.info_top = self.info_top.min(lines.len().saturating_sub(rows));
        for (r, (l, first)) in lines.iter().skip(self.info_top).take(rows).enumerate() {
            f.draw(cv, if *first { 8 } else { 20 }, 25 + r as i32 * 15, l, 12, TEXT, W - 20);
        }
        f.draw(cv, 6, KEYS_Y + 1, t("keys.help", lang), 12, GREY, W - 12);
    }

    fn draw_sigs(&mut self, cv: &mut Canvas, f: &mut Font) {
        let lang = self.lang;
        let n = sp_scanner_core::clam::db_signatures(&sp_scanner_core::db_dir());
        f.draw(cv, 8, 27, t("sigs.count", lang), 12, GREY, 150);
        if n == 0 {
            f.draw(cv, 8, 44, t("sigs.none", lang), 12, ORANGE, W - 16);
        } else {
            f.draw(cv, 160, 27, &format!("{n}{}", t("sigs.unit", lang)), 12, TEXT, W - 168);
            let db = sp_scanner_core::db_dir();
            let line = format!(
                "{}{}{u}   {}{}{u}",
                t("sigs.elf", lang),
                sp_scanner_core::clam::db_elf_signatures(&db),
                t("sigs.extra", lang),
                sp_scanner_core::clam::db_extra_signatures(&db),
                u = t("sigs.unit", lang)
            );
            f.draw(cv, 8, 44, &line, 12, TEXT, W - 16);
        }
        f.draw(cv, 8, 66, t("sigs.clamav", lang), 12, GREY, W - 16);
        for (k, (name, date, ver)) in sp_scanner_core::clam::clamav_versions().iter().enumerate() {
            f.draw(cv, 16, 84 + k as i32 * 17, &format!("{name}  v{ver}  {date}"), 12, TEXT, W - 24);
        }
        for (k, l) in wrap(f, t("sigs.update", lang), 12, W - 16, 2).iter().enumerate() {
            f.draw(cv, 8, 120 + k as i32 * 15, l, 12, GREY, W - 16);
        }
        f.draw(cv, 6, KEYS_Y + 1, t("keys.sigs", lang), 12, GREY, W - 12);
    }

    fn draw_result(&mut self, cv: &mut Canvas, f: &mut Font, fb: &mut Font) {
        let lang = self.lang;
        let Some(rep) = self.report.clone() else { return };
        let (d, w, i) = (rep.count(Level::Danger), rep.count(Level::Warn), rep.count(Level::Info));
        fb.draw(cv, 6, 24, &format!("{}{d}", t("sum.danger", lang)), 14, RED, 90);
        fb.draw(cv, 100, 24, &format!("{}{w}", t("sum.warn", lang)), 14, ORANGE, 90);
        fb.draw(cv, 194, 24, &format!("{}{i}", t("sum.info", lang)), 14, GREY, 120);
        let dv = |k: &str| rep.device.get(k).map(String::as_str).unwrap_or("");
        let patch_label = if lang == Lang::Ja { "パッチ" } else { "patch" };
        let dline = format!(
            "{} {}  Android {}  {} {}",
            dv("ro.product.manufacturer"),
            dv("ro.product.model"),
            dv("ro.build.version.release"),
            patch_label,
            dv("ro.build.version.security_patch")
        );
        f.draw(cv, 6, 43, &dline, 12, GREY, W - 12);
        let sorted = rep.sorted_findings();
        let malware = rep.findings.iter().any(|f| f.code == "malware");
        let n = sorted.len() + 1;
        if self.result_sel < self.result_top {
            self.result_top = self.result_sel;
        }
        if self.result_sel >= self.result_top + 3 {
            self.result_top = self.result_sel + 1 - 3;
        }
        for r in 0..3 {
            let k = self.result_top + r;
            if k >= n {
                break;
            }
            let y = 60 + r as i32 * 20;
            if k == self.result_sel {
                cv.round_rect(4, y, W - 8, 19, 4, PANEL);
            }
            let (line, color) = if k == 0 {
                if malware {
                    (t("result.hit", lang).to_string(), RED)
                } else if rep.scanned_files == 0 {
                    (t("result.noscan", lang).to_string(), GREY)
                } else {
                    (t("result.clean", lang).to_string(), GREEN)
                }
            } else {
                let fd = sorted[k - 1];
                let c = match fd.level {
                    Level::Danger => RED,
                    Level::Warn => ORANGE,
                    Level::Info => GREY,
                };
                (format!("[{}] {}", text::level(fd.level, lang), text::finding(fd.code, lang)), c)
            };
            f.draw(cv, 10, y + 3, &line, 12, color, W - 20);
        }
        // 選んだ行の詳しい内容(アプリの名前と理由)
        let detail = if self.result_sel == 0 {
            if lang == Lang::Ja {
                format!("{} ファイル、{} MB、{:.0} 秒", rep.scanned_files, rep.scanned_bytes / 1_048_576, rep.seconds)
            } else {
                format!("{} files, {} MB, {:.0} s", rep.scanned_files, rep.scanned_bytes / 1_048_576, rep.seconds)
            }
        } else {
            let fd = sorted[self.result_sel - 1];
            if sp_scanner_core::advice::is_advice(fd.code) {
                text::advice_short(fd.code, fd.confidence, lang).to_string()
            } else {
                format!("{} {}", fd.subject, fd.detail)
            }
        };
        for (k, l) in wrap(f, &detail, 12, W - 12, 2).iter().enumerate() {
            f.draw(cv, 6, 121 + k as i32 * 15, l, 12, TEXT, W - 12);
        }
        f.draw(cv, 6, KEYS_Y + 1, t("keys.result", lang), 12, GREY, W - 12);
    }
}

fn main() {
    unsafe {
        libc::signal(libc::SIGTERM, on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
    let lang = config_lang();
    // 確かめ用:SP_SCANNER_SNAPSHOT=ファイル なら、一覧の画面を 1 枚描いて PPM で書き出して終える
    // (画面には出さない。ランチャーの帯と重ならずに見た目を確かめるため)
    if let Some(path) = std::env::var_os("SP_SCANNER_SNAPSHOT") {
        let (mut regular, mut bold) = match (Font::open(font::REGULAR), Font::open(font::BOLD)) {
            (Ok(r), Ok(b)) => (r, b),
            _ => std::process::exit(1),
        };
        let mut app = App::new(lang);
        app.dev = device_state();
        // SP_SCANNER_SNAPSHOT_SCREEN=running:段階:% で、調べている画面を描く(例 running:connect:0)
        if let Ok(spec) = std::env::var("SP_SCANNER_SNAPSHOT_SCREEN") {
            let parts: Vec<&str> = spec.split(':').collect();
            match parts.first().copied() {
                // menu:行の番号(0 から)
                Some("menu") => app.menu_sel = parts.get(1).and_then(|n| n.parse().ok()).unwrap_or(3).min(ITEMS.len() - 1),
                Some("help") => app.screen = Screen::Help,
                Some("sigs") => app.screen = Screen::Sigs,
                Some("info") => {
                    app.screen = Screen::Info;
                    app.info = scan::device_info().ok();
                }
                _ => {}
            }
            if parts.first() == Some(&"running") {
                let phase: &'static str = match parts.get(1).copied().unwrap_or("scan") {
                    "connect" => "connect",
                    "checks" => "checks",
                    "listing" => "listing",
                    _ => "scan",
                };
                let pct: u32 = parts.get(2).and_then(|p| p.parse().ok()).unwrap_or(0);
                app.screen = Screen::Running;
                app.scanning = true;
                app.progress = Progress {
                    phase,
                    percent: pct,
                    eta_secs: if pct > 0 { Some(754) } else { None },
                    done_files: 120 * pct as u64 / 100 * 6,
                    total_files: 799,
                    done_bytes: 13_428 * 1_048_576 * pct as u64 / 100,
                    total_bytes: 13_428 * 1_048_576,
                };
            }
        }
        let mut cv = Canvas::new(W as usize, H as usize);
        app.draw(&mut cv, &mut regular, &mut bold);
        let mut out = format!("P6\n{W} {H}\n255\n").into_bytes();
        for p in &cv.px {
            out.extend_from_slice(&[p.0, p.1, p.2]);
        }
        let _ = std::fs::write(path, out);
        return;
    }
    let mut fbdev = match Framebuffer::open(&std::env::var("SP_SCANNER_FB").unwrap_or_else(|_| "/dev/fb0".into())) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("sp-scanner-ui: framebuffer: {e}");
            std::process::exit(1);
        }
    };
    let (mut regular, mut bold) = match (Font::open(font::REGULAR), Font::open(font::BOLD)) {
        (Ok(r), Ok(b)) => (r, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("sp-scanner-ui: font: {e}");
            std::process::exit(1);
        }
    };
    let mut kb = Keyboard::open();
    let mut app = App::new(lang);
    if !kb.found() {
        app.toast(t("no_keyboard", lang), RED);
    }
    let mut cv = Canvas::new(fbdev.w.min(W as usize), fbdev.h.min(H as usize));
    let mut last_tick = Instant::now();
    loop {
        if STOP.load(Ordering::SeqCst) {
            // 閉じるときは、調べている途中なら取り消す(microSD には書いていないので、待たずに終える)
            app.cancel.store(true, Ordering::SeqCst);
            break;
        }
        let mut quit = false;
        for k in kb.poll() {
            quit |= app.key(k);
        }
        if quit {
            app.cancel.store(true, Ordering::SeqCst);
            break;
        }
        while let Ok(m) = app.rx.try_recv() {
            app.handle(m);
        }
        if !app.scanning && app.screen != Screen::Running && app.last_status.elapsed() > Duration::from_secs(3) {
            app.request_status();
        }
        // 電池と Wi-Fi は 5 秒ごとに読み直す
        if app.last_power.elapsed() >= Duration::from_secs(5) {
            app.last_power = Instant::now();
            let st = status::read();
            if st != app.status {
                app.status = st;
                app.dirty = true;
            }
        }
        // 通知が消える時のために、1 秒ごとにも描き直す
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            app.dirty = true;
        }
        if app.dirty {
            app.dirty = false;
            app.draw(&mut cv, &mut regular, &mut bold);
            fbdev.present(&cv);
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}
