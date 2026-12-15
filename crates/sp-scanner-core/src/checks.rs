//! 定義を使わない確認(ビルド、特別な権限、見慣れない名前のシステムのアプリ、アプリの権限)。

use crate::adb::Shell;
use crate::device::Package;
use crate::report::{Level, Report};
use std::collections::{BTreeMap, BTreeSet};

/// メーカーと Google 以外のシステムのアプリを探すときに、よくある提供元として扱う接頭辞。
const COMMON_PREFIXES: &[&str] = &[
    "android",
    "com.android.",
    "com.google.",
    "org.chromium.",
    "com.qualcomm.",
    "com.qti.",
    "vendor.qti.",
    "org.codeaurora.",
    "com.mediatek.",
    "com.mtk.",
    "com.unisoc.",
    "com.sprd.",
    "com.spreadtrum.",
];

/// アプリ検査で、持っていれば知らせる権限。
pub const SENSITIVE_PERMISSIONS: &[&str] = &[
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.READ_PHONE_STATE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.RECEIVE_BOOT_COMPLETED",
];

/// 今の年と月(UTC)。
pub fn now_year_month() -> (i64, i64) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    year_month_from_days(secs.div_euclid(86_400))
}

/// 1970-01-01 からの日数を、年と月に(Howard Hinnant の civil_from_days)。
fn year_month_from_days(z: i64) -> (i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m)
}

pub fn check_build(info: &BTreeMap<String, String>, now: (i64, i64), rep: &mut Report) {
    let get = |k: &str| info.get(k).map(String::as_str).unwrap_or("");
    let tags = get("ro.build.tags");
    if !tags.is_empty() && !tags.contains("release-keys") {
        // test-keys は、誰でも持っている試験用の鍵で署名されたファームウェア。安い端末に多い
        rep.add(Level::Warn, "build_test_keys", tags, "");
    }
    if matches!(get("ro.build.type"), "userdebug" | "eng") {
        rep.add(Level::Warn, "build_debug_type", get("ro.build.type"), "");
    }
    if get("ro.debuggable") == "1" {
        rep.add(Level::Warn, "build_debuggable", "", "");
    }
    if get("ro.secure") == "0" {
        rep.add(Level::Danger, "build_insecure", "", "");
    }
    let vb = get("ro.boot.verifiedbootstate");
    if !vb.is_empty() && vb != "green" {
        rep.add(Level::Warn, "verified_boot", vb, "");
    }
    if get("ro.boot.flash.locked") == "0" {
        rep.add(Level::Warn, "bootloader_unlocked", "", "");
    }
    let patch = get("ro.build.version.security_patch");
    let ym: Option<(i64, i64)> = patch.get(0..7).and_then(|s| Some((s[0..4].parse().ok()?, s[5..7].parse().ok()?)));
    match ym {
        Some((y, m)) => {
            let months = (now.0 - y) * 12 + now.1 - m;
            if months >= 12 {
                rep.add(Level::Warn, "old_security_patch", patch, months.to_string());
            }
        }
        None if patch.is_empty() => rep.add(Level::Warn, "no_security_patch", "", ""),
        None => {}
    }
}

fn secure_setting(sh: &dyn Shell, key: &str) -> Vec<String> {
    let v = sh.shell(&format!("settings get secure {key}"), 20);
    let v = v.trim();
    if v.is_empty() || v == "null" {
        return vec![];
    }
    v.split(':').filter(|x| !x.is_empty()).map(|x| x.split('/').next().unwrap_or(x).to_string()).collect()
}

pub fn check_special_access(sh: &dyn Shell, pkgs: &[Package], rep: &mut Report) {
    let system: BTreeSet<&str> = pkgs.iter().filter(|p| p.system).map(|p| p.name.as_str()).collect();
    let side = |n: &str| if system.contains(n) { "system" } else { "user" };
    for name in secure_setting(sh, "enabled_accessibility_services") {
        let s = side(&name);
        rep.add(Level::Warn, "accessibility", name, s);
    }
    for name in secure_setting(sh, "enabled_notification_listeners") {
        let level = if system.contains(name.as_str()) { Level::Info } else { Level::Warn };
        rep.add(level, "notification_listener", name, "");
    }
    let out = sh.shell("dumpsys device_policy", 30);
    let mut admins = BTreeSet::new();
    for part in out.split("ComponentInfo{").skip(1) {
        if let Some(name) = part.split(['/', '}']).next() {
            admins.insert(name.to_string());
        }
    }
    for name in admins {
        let s = side(&name);
        rep.add(Level::Warn, "device_admin", name, s);
    }
    let out = sh.shell("cmd appops query-op --user 0 REQUEST_INSTALL_PACKAGES allow", 30);
    let names: BTreeSet<&str> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_'))
        .collect();
    for name in names {
        let level = if system.contains(name) { Level::Warn } else { Level::Info };
        rep.add(level, "install_unknown_apps", name, side(name));
    }
}

/// `dumpsys package` の署名の欄(`signatures=PackageSignatures{... signatures:[abc1234], past signatures:[]}`、
/// 古い版の `signatures=PackageSignatures{xxx [abc1234]}`)から、今の署名の値を取る。取れなければ空。
pub fn parse_signatures(dump: &str) -> BTreeSet<String> {
    let Some(line) = dump.lines().find(|l| l.contains("signatures=")) else { return BTreeSet::new() };
    let rest = &line[line.find("signatures=").unwrap_or(0) + "signatures=".len()..];
    let inner = match rest.find("signatures:[") {
        Some(i) => &rest[i + "signatures:[".len()..],
        None => match rest.find('[') {
            Some(i) => &rest[i + 1..],
            None => return BTreeSet::new(),
        },
    };
    let inner = inner.split(']').next().unwrap_or("");
    inner
        .split(',')
        .map(|x| x.trim().to_lowercase())
        .filter(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_hexdigit()))
        .collect()
}

/// 1 回の adb で、パッケージごとの署名を取る(署名の行だけを端末で絞る)。取れなかったものは含めない。
fn signatures_of(sh: &dyn Shell, names: &[&str]) -> BTreeMap<String, BTreeSet<String>> {
    let mut result = BTreeMap::new();
    for part in names.chunks(20) {
        let cmd = part
            .iter()
            .map(|n| format!("echo '#{0}'; dumpsys package '{0}' | grep -m1 'signatures='", n))
            .collect::<Vec<_>>()
            .join("; ");
        let out = sh.shell(&cmd, 300);
        let mut current: Option<&str> = None;
        let mut block = String::new();
        let mut flush = |cur: Option<&str>, block: &mut String| {
            if let Some(c) = cur {
                let sigs = parse_signatures(block);
                if !sigs.is_empty() {
                    result.insert(c.to_string(), sigs);
                }
            }
            block.clear();
        };
        for line in out.lines() {
            if let Some(n) = line.trim().strip_prefix('#') {
                flush(current, &mut block);
                current = Some(n);
            } else {
                block.push_str(line);
                block.push('\n');
            }
        }
        flush(current, &mut block);
    }
    result
}

/// オーバーレイの APK に、コード(dex)が入っているか。端末に unzip が無いなどで分からなければ None。
fn overlay_has_dex(sh: &dyn Shell, paths: &[&str]) -> BTreeMap<String, bool> {
    let mut result = BTreeMap::new();
    if paths.is_empty() || sh.shell("command -v unzip", 20).trim().is_empty() {
        return result;
    }
    for part in paths.chunks(20) {
        let cmd = part
            .iter()
            .map(|p| format!("echo '#{0}'; unzip -l '{0}' 2>&1 | grep -E 'Archive:|\\.dex$'", p))
            .collect::<Vec<_>>()
            .join("; ");
        let out = sh.shell(&cmd, 120);
        let mut current: Option<&str> = None;
        let (mut readable, mut dex) = (false, false);
        let mut done: Vec<(String, bool, bool)> = vec![];
        for line in out.lines() {
            let t = line.trim();
            if let Some(n) = t.strip_prefix('#') {
                if let Some(c) = current {
                    done.push((c.to_string(), readable, dex));
                }
                current = Some(n);
                (readable, dex) = (false, false);
            } else if t.contains("Archive:") {
                readable = true;
            } else if t.ends_with(".dex") {
                dex = true;
            }
        }
        if let Some(c) = current {
            done.push((c.to_string(), readable, dex));
        }
        for (p, readable, dex) in done {
            if readable {
                result.insert(p, dex);
            }
        }
    }
    result
}

/// 「(件数) 名前, 名前」の形に。何が除かれたか分かるように、名前を残す。
fn grouped_subject(names: &[String]) -> String {
    format!("({}) {}", names.len(), names.join(", "))
}

/// メーカー名とも Google とも、よくあるチップの会社とも関係のない名前のシステムのアプリ。
/// これだけでマルウェアとは言えないので、見直す候補として出す。デフォルトの調査では、これを抜き出す。
/// 返すのは、名前が当たらなかったすべてのアプリ(出し方をまとめても、APK の検査の対象は変わらない)。
/// 出し方は、重要な順に:
/// 1. `unusual_system_app_updated`:システムのアプリなのに、実体が /data/app/ にある(更新された、または差し替えられた)
/// 2. `unusual_system_app`:署名がプラットフォームと同じと確かめられず、名前も見慣れない(署名が取れない場合も)
/// 3. `unusual_system_app_platform_signed`:プラットフォームと同じ署名(メーカーの本体のアプリ)を 1 行に
/// 4. `unusual_system_app_overlay`:コードを持たないオーバーレイを 1 行に
pub fn check_unusual_system_apps(sh: &dyn Shell, info: &BTreeMap<String, String>, pkgs: &[Package], rep: &mut Report) -> Vec<Package> {
    let brands: BTreeSet<String> = ["ro.product.manufacturer", "ro.product.brand"]
        .iter()
        .filter_map(|k| info.get(*k))
        .map(|b| b.to_lowercase())
        .filter(|b| !b.is_empty())
        .collect();
    let mut found = Vec::new();
    for p in pkgs.iter().filter(|p| p.system) {
        let n = p.name.to_lowercase();
        if COMMON_PREFIXES.iter().any(|pre| n.starts_with(pre)) || brands.iter().any(|b| n.contains(b.as_str())) {
            continue;
        }
        found.push(p.clone());
    }
    if found.is_empty() {
        return found;
    }

    // 読み取り専用の領域(/system、/system_ext、/product、/vendor、/odm)ではなく /data/ に実体があれば、更新または差し替え
    let is_updated = |p: &Package| p.path.starts_with("/data/");
    let overlay_paths: Vec<&str> =
        found.iter().filter(|p| !is_updated(p) && p.path.contains("/overlay/")).map(|p| p.path.as_str()).collect();
    let dex = overlay_has_dex(sh, &overlay_paths);
    let is_overlay = |p: &Package| !is_updated(p) && p.path.contains("/overlay/") && dex.get(&p.path) != Some(&true);

    // 署名は、/data/app/ のもの(個別に出す)とオーバーレイ(コードが無い)以外で比べる
    let to_sign: Vec<&str> =
        found.iter().filter(|p| !is_updated(p) && !is_overlay(p)).map(|p| p.name.as_str()).collect();
    let platform = if to_sign.is_empty() { None } else { signatures_of(sh, &["android"]).remove("android") };
    let sigs = match &platform {
        Some(_) => signatures_of(sh, &to_sign),
        None => BTreeMap::new(),
    };

    let (mut updated, mut plain, mut signed, mut overlays) = (vec![], vec![], vec![], vec![]);
    for p in &found {
        if is_updated(p) {
            updated.push(p);
        } else if is_overlay(p) {
            overlays.push(p.name.clone());
        } else if platform.is_some() && sigs.get(&p.name).is_some_and(|s| Some(s) == platform.as_ref()) {
            signed.push(p.name.clone());
        } else {
            plain.push(p);
        }
    }
    for p in updated {
        rep.add(Level::Info, "unusual_system_app_updated", &p.name, &p.path);
    }
    for p in plain {
        rep.add(Level::Info, "unusual_system_app", &p.name, &p.path);
    }
    if !signed.is_empty() {
        rep.add(Level::Info, "unusual_system_app_platform_signed", grouped_subject(&signed), "");
    }
    if !overlays.is_empty() {
        rep.add(Level::Info, "unusual_system_app_overlay", grouped_subject(&overlays), "");
    }
    found
}

/// 注意の要る権限から外す、ほとんどのアプリが持つ権限(判断の材料では数えない)。
pub const ORDINARY_PERMISSIONS: &[&str] = &["android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.QUERY_ALL_PACKAGES"];

/// `dumpsys package` から読んだ、アプリの版と権限。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppFacts {
    pub version: Option<String>,
    /// 与えられている権限(`SENSITIVE_PERMISSIONS` のうち)
    pub granted: BTreeSet<String>,
    /// 求めている権限(`SENSITIVE_PERMISSIONS` のうち)
    pub requested: BTreeSet<String>,
}

pub fn parse_app_facts(dump: &str) -> AppFacts {
    let version = dump.lines().find_map(|l| l.trim().strip_prefix("versionName=")).map(String::from);
    let mut granted = BTreeSet::new();
    let mut requested = BTreeSet::new();
    for l in dump.lines() {
        let t = l.trim();
        if let Some((perm, rest)) = t.split_once(": granted=") {
            if rest.starts_with("true") && SENSITIVE_PERMISSIONS.contains(&perm) {
                granted.insert(perm.to_string());
            }
        } else if t.starts_with("android.permission.") && !t.contains(' ') && SENSITIVE_PERMISSIONS.contains(&t) {
            requested.insert(t.to_string());
        }
    }
    AppFacts { version, granted, requested }
}

pub fn app_facts(sh: &dyn Shell, name: &str) -> AppFacts {
    parse_app_facts(&sh.shell(&format!("dumpsys package {name}"), 60))
}

/// アプリ検査:版、入れた元、持っている注意の要る権限。
pub fn app_details(sh: &dyn Shell, pkg: &Package, rep: &mut Report) {
    let facts = app_facts(sh, &pkg.name);
    rep.add(
        Level::Info,
        "app_info",
        &pkg.name,
        format!(
            "version={} installer={} {} {}",
            facts.version.as_deref().unwrap_or("?"),
            if pkg.installer.is_empty() { "none" } else { &pkg.installer },
            if pkg.system { "system" } else { "user" },
            pkg.path
        ),
    );
    for perm in SENSITIVE_PERMISSIONS {
        let short = perm.rsplit('.').next().unwrap_or(perm);
        if facts.granted.contains(*perm) {
            rep.add(Level::Warn, "app_permission", &pkg.name, format!("{short} granted"));
        } else if facts.requested.contains(*perm) {
            rep.add(Level::Info, "app_permission", &pkg.name, format!("{short} requested"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::tests::FakeShell;

    fn info(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn pkg(name: &str, system: bool) -> Package {
        Package { name: name.into(), path: "/p".into(), system, installer: String::new() }
    }

    #[test]
    fn days_to_year_month() {
        assert_eq!(year_month_from_days(0), (1970, 1));
        assert_eq!(year_month_from_days(20_430), (2025, 12)); // 2025-12-08
        assert_eq!(year_month_from_days(20_795), (2026, 12)); // 2026-12-08
    }

    #[test]
    fn build_checks_flag_test_keys_and_old_patch() {
        let mut rep = Report::default();
        check_build(
            &info(&[
                ("ro.build.tags", "test-keys"),
                ("ro.build.type", "userdebug"),
                ("ro.debuggable", "1"),
                ("ro.secure", "1"),
                ("ro.boot.verifiedbootstate", "orange"),
                ("ro.build.version.security_patch", "2020-01-05"),
            ]),
            (2026, 12),
            &mut rep,
        );
        let codes: BTreeSet<_> = rep.findings.iter().map(|f| f.code).collect();
        assert_eq!(
            codes,
            ["build_debug_type", "build_debuggable", "build_test_keys", "old_security_patch", "verified_boot"].into()
        );
        let mut rep = Report::default();
        check_build(
            &info(&[
                ("ro.build.tags", "release-keys"),
                ("ro.build.type", "user"),
                ("ro.secure", "1"),
                ("ro.boot.verifiedbootstate", "green"),
                ("ro.build.version.security_patch", "2026-06-01"),
            ]),
            (2026, 12),
            &mut rep,
        );
        assert!(rep.findings.is_empty());
    }

    #[test]
    fn unusual_system_apps_skip_brand_and_common() {
        let mut rep = Report::default();
        let pkgs = vec![
            pkg("com.google.android.gms", true),
            pkg("com.acme.camera", true),
            pkg("com.xyz.update", true),
            pkg("com.other", false),
        ];
        let found = check_unusual_system_apps(&FakeShell::new(&[]), &info(&[("ro.product.manufacturer", "ACME")]), &pkgs, &mut rep);
        assert_eq!(found.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["com.xyz.update"]);
    }

    fn pkg_at(name: &str, path: &str) -> Package {
        Package { name: name.into(), path: path.into(), system: true, installer: String::new() }
    }

    const SIG_LINE: &str = "    signatures=PackageSignatures{4a1b2c3 version:3, signatures:[5d3f1a2b], past signatures:[]}\n";

    #[test]
    fn signatures_parse_new_and_old_forms() {
        assert_eq!(parse_signatures(SIG_LINE), ["5d3f1a2b".to_string()].into());
        let two = "signatures=PackageSignatures{1 version:3, signatures:[aa11, BB22], past signatures:[cc33]}";
        assert_eq!(parse_signatures(two), ["aa11".to_string(), "bb22".to_string()].into());
        assert_eq!(parse_signatures("signatures=PackageSignatures{7f [9e8d7c]}"), ["9e8d7c".to_string()].into());
        assert!(parse_signatures("versionName=1.0\n").is_empty());
        assert!(parse_signatures("signatures=PackageSignatures{1 version:3, signatures:[], past signatures:[]}").is_empty());
    }

    fn unusual_fixture(with_unzip: bool) -> (FakeShell, Vec<Package>) {
        let mut replies: Vec<(&'static str, &str)> = vec![
            ("echo '#android'", "#android\n    signatures=PackageSignatures{4a1b2c3 version:3, signatures:[5d3f1a2b], past signatures:[]}\n"),
            (
                "echo '#com.over.b'",
                "#com.over.b\n#com.mfg.core\n    signatures=PackageSignatures{9 version:3, signatures:[5d3f1a2b], past signatures:[]}\n#com.vendor.odd\n    signatures=PackageSignatures{8 version:3, signatures:[0badf00d], past signatures:[]}\n#com.nosig.app\n",
            ),
        ];
        if with_unzip {
            replies.push(("command -v unzip", "/system/bin/unzip\n"));
            replies.push((
                "echo '#/product/overlay/A.apk'",
                "#/product/overlay/A.apk\nArchive:  /product/overlay/A.apk\n#/product/overlay/B.apk\nArchive:  /product/overlay/B.apk\n      9000  01-01-2009 00:00   classes.dex\n",
            ));
        }
        let sh = FakeShell::new(&replies);
        let pkgs = vec![
            pkg_at("com.over.a", "/product/overlay/A.apk"),
            pkg_at("com.over.b", "/product/overlay/B.apk"),
            pkg_at("com.mfg.core", "/system/priv-app/Core/Core.apk"),
            pkg_at("com.vendor.odd", "/vendor/app/Odd/Odd.apk"),
            pkg_at("com.nosig.app", "/system_ext/app/N/N.apk"),
            pkg_at("com.upd.app", "/data/app/~~x==/com.upd.app-1/base.apk"),
            pkg_at("com.google.x", "/system/app/G/G.apk"),
        ];
        (sh, pkgs)
    }

    #[test]
    fn unusual_split_by_overlay_signature_and_area() {
        let (sh, pkgs) = unusual_fixture(true);
        let mut rep = Report::default();
        let found = check_unusual_system_apps(&sh, &info(&[]), &pkgs, &mut rep);
        let got: Vec<_> = rep.findings.iter().map(|f| (f.code, f.subject.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("unusual_system_app_updated", "com.upd.app"),
                ("unusual_system_app", "com.over.b"),
                ("unusual_system_app", "com.vendor.odd"),
                ("unusual_system_app", "com.nosig.app"),
                ("unusual_system_app_platform_signed", "(1) com.mfg.core"),
                ("unusual_system_app_overlay", "(1) com.over.a"),
            ]
        );
        // com.over.b は dex を持つので、オーバーレイとは扱わず、署名を調べる(取れないので個別)
        // 検査の対象は、まとめ方によらず、名前が当たらなかったすべて(com.google.x だけが外れる)
        assert_eq!(found.len(), 6);
        assert!(found.iter().all(|p| p.name != "com.google.x"));
    }

    #[test]
    fn overlay_with_dex_is_not_grouped() {
        let (sh, pkgs) = unusual_fixture(true);
        let mut rep = Report::default();
        check_unusual_system_apps(&sh, &info(&[]), &pkgs, &mut rep);
        let over = rep.findings.iter().find(|f| f.code == "unusual_system_app_overlay").unwrap();
        assert!(!over.subject.contains("com.over.b"));
        assert!(rep.findings.iter().any(|f| f.code == "unusual_system_app" && f.subject == "com.over.b"));
    }

    #[test]
    fn overlay_falls_back_to_path_without_unzip() {
        let (sh, pkgs) = unusual_fixture(false);
        let mut rep = Report::default();
        check_unusual_system_apps(&sh, &info(&[]), &pkgs, &mut rep);
        let over = rep.findings.iter().find(|f| f.code == "unusual_system_app_overlay").unwrap();
        assert_eq!(over.subject, "(2) com.over.a, com.over.b");
    }

    #[test]
    fn unusual_without_platform_signature_stays_listed() {
        // dumpsys から署名が取れないときは、まとめず、従来どおり個別に出す(黙って捨てない)
        let sh = FakeShell::new(&[]);
        let pkgs = vec![pkg_at("com.mfg.core", "/system/priv-app/Core/Core.apk")];
        let mut rep = Report::default();
        let found = check_unusual_system_apps(&sh, &info(&[]), &pkgs, &mut rep);
        assert_eq!(found.len(), 1);
        assert_eq!(rep.findings[0].code, "unusual_system_app");
    }

    #[test]
    fn special_access() {
        let sh = FakeShell::new(&[
            ("settings get secure enabled_accessibility_services", "com.evil/.Svc:com.sys/.A\n"),
            ("settings get secure enabled_notification_listeners", "null\n"),
            ("dumpsys device_policy", "  Admin: ComponentInfo{com.mdm/com.mdm.Admin}\n"),
            ("cmd appops query-op", "com.sys\ncom.browser\n"),
        ]);
        let mut rep = Report::default();
        check_special_access(&sh, &[pkg("com.sys", true)], &mut rep);
        let mut got: Vec<_> = rep.findings.iter().map(|f| (f.code, f.subject.as_str(), f.level)).collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("accessibility", "com.evil", Level::Warn),
                ("accessibility", "com.sys", Level::Warn),
                ("device_admin", "com.mdm", Level::Warn),
                ("install_unknown_apps", "com.browser", Level::Info),
                ("install_unknown_apps", "com.sys", Level::Warn),
            ]
        );
    }

    #[test]
    fn app_permissions() {
        let sh = FakeShell::new(&[(
            "dumpsys package com.x",
            "    versionName=1.2.3\n    requested permissions:\n      android.permission.READ_SMS\n      android.permission.CAMERA\n    runtime permissions:\n      android.permission.CAMERA: granted=true, flags=[ ]\n",
        )]);
        let mut rep = Report::default();
        app_details(&sh, &Package { name: "com.x".into(), path: "/data/app/x/base.apk".into(), system: false, installer: "com.android.vending".into() }, &mut rep);
        let got: Vec<_> = rep.findings.iter().map(|f| (f.code, f.level, f.detail.split(' ').next().unwrap().to_string())).collect();
        assert_eq!(
            got,
            vec![
                ("app_info", Level::Info, "version=1.2.3".to_string()),
                ("app_permission", Level::Info, "READ_SMS".to_string()),
                ("app_permission", Level::Warn, "CAMERA".to_string()),
            ]
        );
    }
}
