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
        "tmp_not_ram" => (
            "一時の置き場所(/tmp)がメモリの上ではないので、microSD やディスクを傷めないよう、ファイルを取り出さずに、ハッシュだけで照らしました。SP_SCANNER_TMP で置き場所を指定すると、取り出して検査します",
            "The temp location (/tmp) is not in memory, so to spare the microSD or disk, files were not extracted and were checked by hashes only. Set SP_SCANNER_TMP to choose a location and extract files",
        ),
        "large_hash_only" => (
            "メモリや一時の置き場所に入らない大きなファイルは、ファイル全体のハッシュの定義だけで照らしました(中身の定義は使っていません)",
            "Files too large for the available memory/temp space were checked against whole-file hash signatures only",
        ),
        "zip_inspected" => (
            "大きな APK/jar の中のコード(classes*.dex、lib の .so、AndroidManifest.xml)を 1 つずつ取り出して調べました。数は、APK の数、調べたエントリの数 / 容量です",
            "Code inside large APK/jar files (classes*.dex, lib .so, AndroidManifest.xml) was extracted and scanned entry by entry. Counts: APKs, entries scanned / size",
        ),
        "zip_not_budget" => (
            "メモリや一時の置き場所に入らず、調べなかった ZIP の中のエントリがあります",
            "Entries inside ZIP files that did not fit in memory/temp space were not scanned",
        ),
        "zip_not_failed" => (
            "取り出せなかったか、調べられなかった ZIP の中のエントリがあります(暗号化、ZIP64、名前の問題、ClamAV の失敗など)",
            "Entries inside ZIP files could not be extracted or scanned (encrypted, ZIP64, unusual name, ClamAV failure, etc.)",
        ),
        "zip_not_nested" => (
            "ZIP の中の入れ物(assets などの .dex/.so/.jar/.apk)は取り出していません(入れ子は調べません)",
            "Containers inside ZIP files (.dex/.so/.jar/.apk under assets etc.) were not extracted (nested files are not scanned)",
        ),
        "zip_dup" => (
            "ZIP の中で、ほかの APK と同じ内容(CRC-32 と大きさが同じ)のエントリは、1 回だけ調べて、残りは省きました。数は省いたエントリ、容量です",
            "Entries identical to ones already scanned in other ZIP files (same CRC-32 and size) were skipped. Counts: entries skipped, size",
        ),
        "zip_list_failed" => (
            "中の一覧を読めなかった ZIP があります(ファイル全体のハッシュだけで照らしました)",
            "Some ZIP files could not be listed (checked by whole-file hash only)",
        ),
        "zip_limit" => (
            "ZIP の中身の検査には限りがあります。ClamAV が APK 全体を見るときだけ使う条件の定義には当たりません。当たりなしは、安全の証明ではありません",
            "Scanning inside ZIP files is limited: signatures that depend on ClamAV seeing the whole APK container cannot match. No match is not proof of safety",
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
        "advice_user_app" => ("対処: 利用者のアプリを取り除いてください", "What to do: remove the user app"),
        "advice_system_app" => ("対処: システムのアプリを利用者から外してください", "What to do: remove the system app"),
        "advice_framework" => ("対処: Android 本体のファイルです", "What to do: an Android core file matched"),
        "advice_unknown_place" => ("対処: 当たった場所の種類を判定できませんでした", "What to do: the kind of location is unknown"),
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

/// 対処の案内の短い説明(画面用。2 行に収まる長さ)。`confidence` は `high` か、それ以外(`medium`)。
pub fn advice_short(code: &str, confidence: Option<&str>, lang: Lang) -> &'static str {
    let high = confidence == Some("high");
    let (ja, en) = match (code, high) {
        ("advice_user_app", true) => ("既知のマルウェアと同じです。アプリを消してください", "Known malware. Remove the app"),
        ("advice_user_app", false) => ("マルウェアの特徴と一致しました。入れた元を確かめて、消してください", "Matches malware code. Check the source, then remove"),
        ("advice_system_app", true) => ("既知のマルウェアと同じです。利用者から外してください", "Known malware. Remove it for your user"),
        ("advice_system_app", false) => ("マルウェアの特徴と一致しました。入れた元を確かめて、外してください", "Matches malware code. Check the source, then remove"),
        ("advice_framework", true) => ("既知のマルウェアと同じです。ファームウェアを書き直してください", "Known malware. Reflash the firmware"),
        ("advice_framework", false) => ("マルウェアの特徴と一致しました。ファームウェアを書き直してください", "Matches malware code. Reflash the firmware"),
        ("advice_unknown_place", _) => ("場所が不明です。持ち主に覚えがなければ消してください", "Unknown place. Remove the owner app if you do not recognize it"),
        _ => ("", ""),
    };
    if lang == Lang::Ja { ja } else { en }
}

fn names(subject: &str) -> Vec<&str> {
    subject.split(',').filter(|s| !s.is_empty()).collect()
}

/// 対処の案内の本文(CLI 用。複数行)。コマンドは、シェルに安全な名前のときだけ出す。
pub fn advice_body(f: &crate::Finding, lang: Lang) -> String {
    use crate::advice::is_shell_safe;
    let ja = lang == Lang::Ja;
    let high = f.confidence == Some("high");
    let mut out = String::new();
    let mut line = |s: &str| {
        out.push_str(s);
        out.push('\n');
    };
    let manual = if ja {
        "  ・名前に特殊な文字があるので、設定の画面から操作してください(コマンドは出しません)。"
    } else {
        "  - The name has special characters; use the Settings screen (no command is shown)."
    };
    line(if ja { "  ・この検査は、端末に何も書かず、何も消しません。次の手順は、自分で行ってください。" }
         else { "  - This scan changes nothing on the device. Do the steps below yourself." });
    line(match (high, ja) {
        (true, true) => "  ・既知のマルウェアと同じファイルです。取り除いてください。",
        (false, true) => "  ・既知のマルウェアに特徴的なコードの一部と一致しました(同じ系統の別の版かもしれません)。取り除いてください。",
        (true, false) => "  - The file is identical to known malware. Remove it.",
        (false, false) => "  - A part of the file matches code characteristic of known malware (it may be another version of the same family). Remove it.",
    });
    // 似ているだけのときは、取り除いて困るものでないかを、入れた元で確かめる
    let source = |line: &mut dyn FnMut(&str)| {
        if high || f.code == "advice_framework" {
            return;
        }
        line(if ja { "  ・取り除く前に、入れた元を確かめてください。Play ストアなど正規の配布元から、自分で入れたものかを見てください。" }
             else { "  - Before removing, check where it came from: did you install it yourself from a legitimate source such as the Play Store?" });
        for l in f.detail.lines().filter(|l| *l != "updated") {
            let (n, inst) = l.split_once('\t').unwrap_or((l, ""));
            let inst = if inst.is_empty() { if ja { "不明" } else { "unknown" } } else { inst };
            line(&format!("      {n}: {inst}"));
        }
    };
    match f.code {
        "advice_user_app" => {
            source(&mut line);
            line(if ja { "  ・アンインストールしてください。設定のアプリの画面から、または次のコマンドで行えます。" }
                 else { "  - Uninstall it. Do it yourself from Settings > Apps or with the command below (nothing is done automatically)." });
            for n in names(&f.subject) {
                if is_shell_safe(n) { line(&format!("      adb shell pm uninstall {n}")); } else { line(manual); }
            }
            line(if ja { "  ・そのアプリが触れた可能性のあるものを見直してください。パスワードの変更と、不審な権限(ユーザー補助、端末の管理)の確認です。" }
                 else { "  - Review what the app may have touched: change passwords and check suspicious permissions (accessibility, device admin)." });
        }
        "advice_system_app" => {
            source(&mut line);
            line(if ja { "  ・システムのアプリは、root なしでは完全には消せません。利用者から外すには、次のコマンドを実行してください。" }
                 else { "  - A system app cannot be fully removed without root. To remove it for your user, run the command below yourself." });
            for n in names(&f.subject) {
                if is_shell_safe(n) {
                    line(&format!("      adb shell pm uninstall --user 0 {n}"));
                    line(&format!("      ({} adb shell cmd package install-existing {n})", if ja { "元に戻すには:" } else { "to undo:" }));
                } else {
                    line(manual);
                }
            }
            line(if ja { "  ・外すだけでは十分ではありません。同じ系統のものが、ほかにも入っている可能性があります。" }
                 else { "  - Removing it is not enough; related files may be installed elsewhere." });
            if f.detail.lines().next() == Some("updated") {
                line(if ja { "  ・/data/app/ の更新版が当たったときは、アンインストールで更新が外れ、出荷時の版に戻ります。" }
                     else { "  - If the updated copy in /data/app/ matched, uninstalling removes the update and returns to the factory version." });
            }
        }
        "advice_framework" => {
            if ja {
                line("  ・アプリの起動に使う Android 本体のファイルです(すべてのアプリの起動の際に動く)。アプリ単位では取り除けません。");
                line("  ・初期化(ファクトリーリセット)をしても、システム領域には効きません。");
                line("  ・対処は次のとおりです。");
                line("      1. メーカーの正規のファームウェアを書き直してください(ブートローダーが開けられ、正規の配布元がある場合)。");
                line("      2. 出荷時から入っていた場合は、同じメーカーのファームウェアでは同じものが入るので、買い替えを考えてください(信頼できるメーカーの機種)。");
                line("  ・それまでは、銀行・決済・2 段階認証・パスワードの入力を、その端末でしないでください。");
                line("    ネットから外してください(Wi-Fi とモバイル通信を切る)。使ったアカウントのパスワードは、別の端末から変更してください。");
            } else {
                line("  - This is an Android core file used to start apps (it runs whenever any app starts). It cannot be removed per app.");
                line("  - A factory reset does not touch the system partition.");
                line("  - Options:");
                line("      1. Reflash the maker's official firmware (if the bootloader can be unlocked and an official source exists).");
                line("      2. If it shipped this way, the same maker's firmware has the same file; consider replacing the device with one from a trusted maker.");
                line("  - Until then, do not enter banking, payment, 2FA or passwords on this device.");
                line("    Take it offline (turn off Wi-Fi and mobile data) and change passwords of accounts you used from another device.");
            }
        }
        _ => {
            line(if ja { "  ・場所の種類を判定できませんでした。当たったファイルの場所は、上の [危険] の行にあります。" }
                 else { "  - The kind of location could not be determined. The location of the matching file is on the [Danger] line above." });
            line(if ja { "  ・持ち主のアプリを入れた覚えがなければ、アンインストールしてください。覚えがあるなら、開発元と配布元を確かめてください。" }
                 else { "  - If you do not remember installing the owner app, uninstall it. If you do, check its developer and where it came from." });
            for n in names(&f.subject) {
                if is_shell_safe(n) { line(&format!("      adb shell pm uninstall {n}")); } else { line(manual); }
            }
        }
    }
    out
}

#[cfg(test)]
mod advice_tests {
    use super::*;
    use crate::{Finding, Level};

    fn f(code: &'static str, subject: &str, detail: &str, conf: &'static str) -> Finding {
        Finding { level: Level::Info, code, subject: subject.into(), detail: detail.into(), confidence: Some(conf) }
    }

    #[test]
    fn bodies_per_kind_and_confidence() {
        let u = advice_body(&f("advice_user_app", "com.a,com.b", "com.a\tcom.android.vending\ncom.b\t", "high"), Lang::Ja);
        assert!(u.contains("既知のマルウェアと同じファイルです") && !u.contains("一部と一致"));
        assert!(u.contains("adb shell pm uninstall com.a\n") && u.contains("pm uninstall com.b\n"));
        assert!(!u.contains("入れた元"));
        let m = advice_body(&f("advice_user_app", "com.a,com.b", "com.a\tcom.android.vending\ncom.b\t", "medium"), Lang::Ja);
        assert!(m.contains("一部と一致しました") && m.contains("入れた元を確かめてください"));
        assert!(m.contains("com.a: com.android.vending") && m.contains("com.b: 不明"));
        assert!(m.contains("pm uninstall com.a\n"));
        let s = advice_body(&f("advice_system_app", "com.s", "com.s\t", "high"), Lang::Ja);
        assert!(s.contains("pm uninstall --user 0 com.s") && s.contains("cmd package install-existing com.s"));
        assert!(!s.contains("更新が外れ"));
        let s = advice_body(&f("advice_system_app", "com.s", "updated\ncom.s\t", "high"), Lang::En);
        assert!(s.contains("returns to the factory version"));
        let fw = advice_body(&f("advice_framework", "", "", "medium"), Lang::Ja);
        assert!(fw.contains("ファクトリーリセット") && fw.contains("買い替え") && fw.contains("2 段階認証"));
        assert!(!fw.contains("入れた元"));
        let q = advice_body(&f("advice_unknown_place", "com.q", "com.q\t", "medium"), Lang::Ja);
        assert!(q.contains("場所の種類を判定できませんでした") && q.contains("入れた覚えがなければ、アンインストールしてください"));
        // この検査が何もしないことと、手順が利用者への指示であること(「取り除きます」のように、検査が行うと読めない)
        for b in [&u, &m, &fw] {
            assert!(b.contains("何も消しません") && !b.contains("取り除きます"));
        }
        // 共通の逃げの文言は出さない
        for b in [&u, &m, &s, &fw, &q] {
            assert!(!b.contains("誤検知") && !b.contains("安全とは限りません"));
        }
        for code in ["advice_user_app", "advice_system_app", "advice_framework", "advice_unknown_place"] {
            assert!(!finding(code, Lang::Ja).is_empty());
            for c in [Some("high"), Some("medium")] {
                assert!(!advice_short(code, c, Lang::En).is_empty() && !advice_short(code, c, Lang::Ja).is_empty());
            }
        }
        assert!(advice_short("advice_user_app", Some("high"), Lang::Ja).contains("既知のマルウェアと同じです"));
        assert!(advice_short("advice_user_app", Some("medium"), Lang::Ja).contains("入れた元を確かめて"));
    }

    #[test]
    fn unsafe_names_get_no_command() {
        for bad in ["a;reboot", "a b", "$(id)", "a`id`", "a\nb", "-x"] {
            for code in ["advice_user_app", "advice_system_app", "advice_unknown_place"] {
                let b = advice_body(&f(code, bad, "", "high"), Lang::Ja);
                assert!(!b.contains("adb shell"), "{bad}: {b}");
                assert!(b.contains("設定の画面から操作してください"));
            }
        }
    }
}
