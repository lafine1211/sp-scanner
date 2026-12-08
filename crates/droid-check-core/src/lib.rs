//! USB でつないだ Android を、ネットに出す前に調べる。
//!
//! - adb(root なし)で、アプリの APK と、アプリの起動に使う Android 本体のファイルを読み、ClamAV の Android 向けの
//!   定義だけで調べる(定義を全部読むと、Cardputer ZERO のメモリ 352 MB に入らないため)。
//! - ビルドの情報、特別な権限を持つアプリ、提供元不明のアプリの許可、メーカーとも Google とも関係の
//!   ない名前のシステムのアプリを、定義なしで洗い出す。
//! - microSD の寿命を縮めないよう、端末のファイルは microSD に書かない。小さなファイルは ClamAV に
//!   直接流し、大きなファイルは端末の上で MD5 を計算して照らす。外部には何も送らない。
//!
//! CLI(`droid-check`)と画面のアプリ(`droid-check-ui`)は、どちらもこのライブラリを使う。

pub mod adb;
pub mod checks;
pub mod clam;
pub mod device;
pub mod report;
pub mod run;
pub mod scan;
pub mod text;

pub use report::{Finding, Level, Report};
pub use scan::{scan, Event, Mode, Progress};

/// 利用者に伝える失敗。`code` は画面と CLI が言葉に置き換える。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckError {
    pub code: &'static str,
    pub detail: String,
}

impl CheckError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self { code, detail: detail.into() }
    }
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl std::error::Error for CheckError {}

pub type Result<T> = std::result::Result<T, CheckError>;

/// Android 向けの定義の置き場所(利用者のホームの下。root は要らない)。
pub fn db_dir() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("DROID_CHECK_DB") {
        return p.into();
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    std::path::PathBuf::from(home).join(".local/share/droid-check/db")
}
