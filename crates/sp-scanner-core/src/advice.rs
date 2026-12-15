//! 当たりが出たときの対処の案内。表示だけで、隔離・駆除・アンインストールは自動では行わない。
//!
//! 当たったファイルの場所を、利用者のアプリ、システムのアプリ、Android 本体の 3 つに分け、種類ごとに
//! 1 回ずつ、結果の最後に案内の finding(`advice_*`)を足す。

use crate::report::{Level, Report};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    UserApp,
    SystemApp,
    Framework,
    Unknown,
}

pub const ADVICE_CODES: [&str; 4] = ["advice_user_app", "advice_system_app", "advice_framework", "advice_common"];

pub fn is_advice(code: &str) -> bool {
    ADVICE_CODES.contains(&code)
}

const SYSTEM_ROOTS: [&str; 6] = ["/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/apex/"];

/// 当たった場所の種類。`owner_is_system` は、持ち主のアプリがシステムのアプリか(アプリでなければ None)。
/// 「パス!エントリ」の形は、! の前のパスで判定する。
pub fn classify(path: &str, owner_is_system: Option<bool>) -> Kind {
    let base = path.split('!').next().unwrap_or(path);
    if base.starts_with("/data/app/") {
        return match owner_is_system {
            Some(false) => Kind::UserApp,
            Some(true) => Kind::SystemApp,
            None => Kind::Unknown,
        };
    }
    let in_system = SYSTEM_ROOTS.iter().any(|r| base.starts_with(r));
    if !in_system && !base.starts_with("/init") {
        return Kind::Unknown;
    }
    let name = base.rsplit('/').next().unwrap_or(base);
    if crate::device::FRAMEWORK_FILES.contains(&base) || name.ends_with(".rc") || (name.ends_with(".so") || is_bin(base)) {
        return Kind::Framework;
    }
    let is_pkg_file = name.ends_with(".apk") || name.ends_with(".jar");
    if is_pkg_file && SYSTEM_ROOTS.iter().any(|r| base.strip_prefix(r).is_some_and(|rest| rest.starts_with("framework/"))) {
        return Kind::Framework;
    }
    if is_pkg_file && owner_is_system == Some(true) {
        return Kind::SystemApp;
    }
    Kind::Unknown
}

fn is_bin(base: &str) -> bool {
    SYSTEM_ROOTS.iter().any(|r| base.strip_prefix(r).is_some_and(|rest| rest.starts_with("bin/")))
}

/// シェルにそのまま渡してよいパッケージ名(`[A-Za-z0-9._]` だけ)。
pub fn is_shell_safe(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
}

/// 当たり(`malware`)があれば、種類ごとに 1 回ずつ案内を足す。`system_pkgs` はシステムのアプリの名前。
pub fn add_advice(rep: &mut Report, system_pkgs: &BTreeSet<String>) {
    let mut user: BTreeSet<String> = BTreeSet::new();
    let mut system: BTreeSet<String> = BTreeSet::new();
    let (mut updated, mut framework, mut any) = (false, false, false);
    for f in rep.findings.iter().filter(|f| f.code == "malware") {
        any = true;
        // detail は「定義名 場所」
        let path = f.detail.split_once(' ').map(|x| x.1).unwrap_or("");
        let owner_sys = if f.subject == "framework" { None } else { Some(system_pkgs.contains(&f.subject)) };
        match classify(path, owner_sys) {
            Kind::UserApp => {
                user.insert(f.subject.clone());
            }
            Kind::SystemApp => {
                system.insert(f.subject.clone());
                updated |= path.starts_with("/data/app/");
            }
            Kind::Framework => framework = true,
            Kind::Unknown => {}
        }
    }
    if !any {
        return;
    }
    let join = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(",");
    if !user.is_empty() {
        rep.add(Level::Info, "advice_user_app", join(&user), "");
    }
    if !system.is_empty() {
        rep.add(Level::Info, "advice_system_app", join(&system), if updated { "updated" } else { "" });
    }
    if framework {
        rep.add(Level::Info, "advice_framework", "", "");
    }
    rep.add(Level::Info, "advice_common", "", "");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn classifies_locations() {
        use Kind::*;
        assert_eq!(classify("/data/app/~~x==/com.a-1/base.apk", Some(false)), UserApp);
        assert_eq!(classify("/data/app/~~x==/com.a-1/split_config.arm64_v8a.apk", Some(false)), UserApp);
        assert_eq!(classify("/data/app/~~x==/com.a-1/base.apk!classes.dex", Some(false)), UserApp);
        assert_eq!(classify("/system/priv-app/A/A.apk", Some(true)), SystemApp);
        assert_eq!(classify("/product/app/B/B.apk!lib/x.so", Some(true)), SystemApp);
        assert_eq!(classify("/data/app/~~y==/com.g.s-1/base.apk", Some(true)), SystemApp);
        assert_eq!(classify("/system/lib64/libandroid_runtime.so", None), Framework);
        assert_eq!(classify("/system/bin/app_process64", None), Framework);
        assert_eq!(classify("/system/framework/services.jar", None), Framework);
        assert_eq!(classify("/vendor/lib64/hw/x.so", None), Framework);
        assert_eq!(classify("/vendor/bin/hw/y", None), Framework);
        assert_eq!(classify("/system/etc/init/a.rc", None), Framework);
        assert_eq!(classify("/init.rc", None), Framework);
        assert_eq!(classify("/sdcard/x.apk", Some(false)), Unknown);
        assert_eq!(classify("/data/app/x/base.apk", None), Unknown);
        assert_eq!(classify("/system/app/Z/Z.apk", None), Unknown);
        assert_eq!(classify("", None), Unknown);
    }

    #[test]
    fn shell_safe_names() {
        assert!(is_shell_safe("com.example.app_1"));
        assert!(!is_shell_safe(""));
        assert!(!is_shell_safe("a b"));
        assert!(!is_shell_safe("a;rm"));
        assert!(!is_shell_safe("a$(x)"));
        assert!(!is_shell_safe("-x"));
        assert!(!is_shell_safe("a\nb"));
    }

    fn rep_with(hits: &[(&str, &str)]) -> Report {
        let mut r = Report::default();
        for (owner, path) in hits {
            r.add(Level::Danger, "malware", *owner, format!("Sig.X {path}"));
        }
        r
    }

    fn codes(r: &Report) -> Vec<&'static str> {
        r.findings.iter().filter(|f| is_advice(f.code)).map(|f| f.code).collect()
    }

    #[test]
    fn no_hits_no_advice() {
        let mut r = Report::default();
        r.add(Level::Info, "sideloaded", "com.a", "unknown");
        add_advice(&mut r, &sys(&[]));
        assert!(codes(&r).is_empty());
    }

    #[test]
    fn one_advice_per_kind() {
        let mut r = rep_with(&[
            ("com.a", "/data/app/x/com.a-1/base.apk"),
            ("com.a", "/data/app/x/com.a-1/split_x.apk"),
            ("com.b", "/data/app/y/com.b-1/base.apk"),
            ("com.sys", "/system/app/S/S.apk"),
            ("framework", "/system/lib64/libandroid_runtime.so"),
            ("framework", "/system/bin/app_process64"),
        ]);
        add_advice(&mut r, &sys(&["com.sys"]));
        assert_eq!(codes(&r), vec!["advice_user_app", "advice_system_app", "advice_framework", "advice_common"]);
        let u = r.findings.iter().find(|f| f.code == "advice_user_app").unwrap();
        assert_eq!(u.subject, "com.a,com.b");
        let s = r.findings.iter().find(|f| f.code == "advice_system_app").unwrap();
        assert_eq!((s.subject.as_str(), s.detail.as_str()), ("com.sys", ""));
    }

    #[test]
    fn updated_system_app_and_unknown_get_common_only() {
        let mut r = rep_with(&[("com.g", "/data/app/x/com.g-1/base.apk")]);
        add_advice(&mut r, &sys(&["com.g"]));
        let s = r.findings.iter().find(|f| f.code == "advice_system_app").unwrap();
        assert_eq!(s.detail, "updated");
        let mut r = rep_with(&[("com.q", "/weird/path.apk")]);
        add_advice(&mut r, &sys(&[]));
        assert_eq!(codes(&r), vec!["advice_common"]);
    }
}

#[cfg(test)]
mod output_tests {
    use super::*;

    #[test]
    fn advice_sorts_after_danger_and_is_in_json_and_not_counted() {
        let mut r = Report::default();
        r.add(Level::Warn, "accessibility", "com.w", "");
        r.add(Level::Danger, "malware", "com.a", "Sig.X /data/app/x/com.a-1/base.apk");
        r.add(Level::Danger, "build_insecure", "", "");
        add_advice(&mut r, &BTreeSet::new());
        let order: Vec<&str> = r.sorted_findings().iter().map(|f| f.code).collect();
        assert_eq!(order, vec!["malware", "build_insecure", "advice_user_app", "advice_common", "accessibility"]);
        assert_eq!((r.count(Level::Danger), r.count(Level::Info)), (2, 0));
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("\"code\":\"advice_user_app\"") && j.contains("\"subject\":\"com.a\""));
    }
}
