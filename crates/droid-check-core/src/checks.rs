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

/// メーカー名とも Google とも、よくあるチップの会社とも関係のない名前のシステムのアプリ。
/// これだけでマルウェアとは言えないので、見直す候補として出す。デフォルトの調査では、これを抜き出す。
pub fn check_unusual_system_apps(info: &BTreeMap<String, String>, pkgs: &[Package], rep: &mut Report) -> Vec<Package> {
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
        rep.add(Level::Info, "unusual_system_app", &p.name, &p.path);
        found.push(p.clone());
    }
    found
}

/// アプリ検査:版、入れた元、持っている注意の要る権限。
pub fn app_details(sh: &dyn Shell, pkg: &Package, rep: &mut Report) {
    let out = sh.shell(&format!("dumpsys package {}", pkg.name), 60);
    let version = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("versionName="))
        .unwrap_or("?")
        .to_string();
    let mut granted = BTreeSet::new();
    let mut requested = BTreeSet::new();
    for l in out.lines() {
        let t = l.trim();
        if let Some((perm, rest)) = t.split_once(": granted=") {
            if rest.starts_with("true") {
                granted.insert(perm.to_string());
            }
        } else if t.starts_with("android.permission.") && !t.contains(' ') {
            requested.insert(t.to_string());
        }
    }
    rep.add(
        Level::Info,
        "app_info",
        &pkg.name,
        format!(
            "version={version} installer={} {} {}",
            if pkg.installer.is_empty() { "none" } else { &pkg.installer },
            if pkg.system { "system" } else { "user" },
            pkg.path
        ),
    );
    for perm in SENSITIVE_PERMISSIONS {
        let short = perm.rsplit('.').next().unwrap_or(perm);
        if granted.contains(*perm) {
            rep.add(Level::Warn, "app_permission", &pkg.name, format!("{short} granted"));
        } else if requested.contains(*perm) {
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
        let found = check_unusual_system_apps(&info(&[("ro.product.manufacturer", "ACME")]), &pkgs, &mut rep);
        assert_eq!(found.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["com.xyz.update"]);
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
