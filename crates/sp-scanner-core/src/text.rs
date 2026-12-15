//! 画面と CLI に出す言葉(日本語と英語)。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ja,
    En,
}

impl Lang {
    /// `LC_ALL`、`LC_MESSAGES`、`LANG` の順に見て、`ja` で始まれば日本語。
    pub fn from_env() -> Lang {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(v) = std::env::var(key) {
                if !v.is_empty() {
                    return if v.starts_with("ja") { Lang::Ja } else { Lang::En };
                }
            }
        }
        Lang::Ja
    }

    pub fn from_code(code: &str) -> Lang {
        if code == "en" { Lang::En } else { Lang::Ja }
    }
}

/// 見つかったことの説明。
pub fn finding(code: &str, lang: Lang) -> &'static str {
    let (ja, en) = match code {
        "malware" => ("ClamAV の定義に当たりました", "Matched a ClamAV signature"),
        "build_test_keys" => (
            "試験用の鍵で署名されたファームウェアです(安い端末に多く、改造を防げません)",
            "Firmware signed with public test keys",
        ),
        "build_debug_type" => ("開発用のビルドです", "Development build"),
        "build_debuggable" => ("誰でも中を調べられる設定(ro.debuggable=1)のビルドです", "Debuggable build (ro.debuggable=1)"),
        "build_insecure" => ("保護が外れたビルドです(ro.secure=0)", "Insecure build (ro.secure=0)"),
        "verified_boot" => ("起動時の検証が通っていません", "Verified boot did not pass"),
        "bootloader_unlocked" => ("ブートローダーのロックが外れています", "Bootloader is unlocked"),
        "old_security_patch" => ("セキュリティパッチが 12 か月以上前です", "Security patch is 12+ months old"),
        "no_security_patch" => ("セキュリティパッチの日付がありません", "No security patch date"),
        "accessibility" => ("ユーザー補助(画面の読み取りと操作)が有効です", "Accessibility service enabled"),
        "notification_listener" => ("通知を読めるアプリです", "Can read notifications"),
        "device_admin" => ("端末の管理アプリです", "Device admin app"),
        "install_unknown_apps" => ("ほかのアプリを入れる許可があります", "Allowed to install other apps"),
        "unusual_system_app" => (
            "メーカー名とも Google とも関係のない名前のシステムのアプリです",
            "System app with an unfamiliar name",
        ),
        "unusual_system_app_updated" => (
            "システムのアプリですが、実体が /data/app/ にあります(更新された、または差し替えられたものです。更新元を確かめます)",
            "System app whose APK is in /data/app/ (updated or replaced; check where the update came from)",
        ),
        "unusual_system_app_platform_signed" => (
            "名前は見慣れませんが、端末の本体(Android)と同じ署名のシステムのアプリです(メーカーの本体のアプリ)",
            "Unfamiliar names, but signed with the same key as the platform (the maker's own apps)",
        ),
        "unusual_system_app_overlay" => (
            "コードを持たない設定の差し替え(オーバーレイ)です",
            "Resource-only overlays (no code)",
        ),
        "sideloaded" => ("Play ストア以外から入ったアプリです", "Installed outside the Play Store"),
        "app_info" => ("アプリの情報", "App info"),
        "app_permission" => ("注意の要る権限", "Sensitive permission"),
        "large_hash_only" => (
            "メモリや一時の置き場所に入らない大きなファイルは、ファイル全体のハッシュの定義だけで照らしました(中身の定義は使っていません)",
            "Files too large for the available memory/temp space were checked against whole-file hash signatures only",
        ),
        "hash_fallback" => (
            "メモリが足りないか ClamAV が失敗したため、ハッシュの定義だけで照らしたファイルがあります",
            "Some files were checked with hash signatures only (low memory or ClamAV failed)",
        ),
        "unreadable" => ("読めなかったファイルがあります(調べていません)", "Some files could not be read (not scanned)"),
        "unreadable_native" => (
            "読めなかったライブラリ・実行ファイルがあります(調べていません。当たりなしでも、安全とは言えません)",
            "Some libraries/binaries could not be read (not scanned; no match does not mean safe)",
        ),
        "unreadable_app" => (
            "読めなかったアプリ(APK)があります(調べていません。当たりなしでも、安全とは言えません)",
            "Some apps (APK) could not be read (not scanned; no match does not mean safe)",
        ),
        "unreadable_config" => (
            "読めなかった init の設定があります(調べていません)",
            "Some init config files could not be read (not scanned)",
        ),
        "elf_db_skipped" => (
            "メモリが足りず、ELF 向けの定義を使わずに調べたネイティブのファイルがあります",
            "Some native files were checked without the ELF signatures (low memory)",
        ),
        _ => ("", ""),
    };
    if ja.is_empty() {
        return "";
    }
    if lang == Lang::Ja { ja } else { en }
}

pub fn level(level: crate::Level, lang: Lang) -> &'static str {
    use crate::Level::*;
    match (level, lang) {
        (Danger, Lang::Ja) => "危険",
        (Warn, Lang::Ja) => "注意",
        (Info, Lang::Ja) => "確認",
        (Danger, Lang::En) => "DANGER",
        (Warn, Lang::En) => "WARN",
        (Info, Lang::En) => "CHECK",
    }
}

/// 失敗の説明(画面の通知と CLI)。
pub fn error(code: &str, lang: Lang) -> &'static str {
    let (ja, en) = match code {
        "no_device" => (
            "Android がつながっていません。左側の USB Switch を Host にして、左側の USB-A につなぎます",
            "No Android. Set the USB Switch to Host and use the left USB-A port",
        ),
        "unauthorized" => ("Android の画面で USB デバッグを許可してください", "Allow USB debugging on the Android"),
        "many_devices" => ("Android を 1 台だけつないでください", "Connect only one Android"),
        "not_ready" => ("Android の準備ができていません", "The Android is not ready"),
        "no_android_db" => (
            "定義がありません。sp-scanner build-db を実行します",
            "No signatures. Run sp-scanner build-db",
        ),
        "no_clamav_db" => (
            "ClamAV の定義がありません。sudo freshclam を実行します",
            "No ClamAV database. Run sudo freshclam",
        ),
        "missing_tool" => ("必要なコマンドがありません(adb、clamscan、sigtool)", "A required tool is missing (adb, clamscan, sigtool)"),
        "package_not_found" => ("そのアプリは入っていません", "That app is not installed"),
        "cancelled" => ("取り消しました", "Cancelled"),
        "bad_password" => ("パスワードが違います", "Wrong password"),
        "freshclam_failed" => (
            "ClamAV の定義を更新できませんでした(ネットにつながっているか確かめます)",
            "Could not update ClamAV (check the network)",
        ),
        "timeout" => ("Android から返事がありません", "The Android did not answer"),
        _ => ("うまくいきませんでした", "Something went wrong"),
    };
    if lang == Lang::Ja { ja } else { en }
}
