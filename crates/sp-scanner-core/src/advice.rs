//! 当たりが出たときの対処の案内。表示だけで、隔離・駆除・アンインストールは自動では行わない。
//!
//! 当たったファイルの場所を、利用者のアプリ、システムのアプリ、Android 本体の 3 つに分け、種類ごとに
//! 1 回ずつ、結果の最後に案内の finding(`advice_*`)を足す。

use crate::device::Package;
use crate::report::{Level, Report};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    UserApp,
    SystemApp,
    Framework,
    Unknown,
}

pub const ADVICE_CODES: [&str; 4] = ["advice_user_app", "advice_system_app", "advice_framework", "advice_unknown_place"];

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

/// 当たり(`malware`)があれば、場所の種類ごとに 1 回ずつ案内を足す。案内の確かさ(`confidence`)は、
/// その種類の当たりのうち、いちばん確かなもの。detail は、先頭が `updated`(更新版のとき)、
/// 続く行が「パッケージ名、タブ、入れた元」。
pub fn add_advice(rep: &mut Report, pkgs: &[Package]) {
    #[derive(Default)]
    struct Group {
        names: BTreeSet<String>,
        high: bool,
        updated: bool,
        any: bool,
    }
    let [mut user, mut system, mut unknown, mut framework] = <[Group; 4]>::default();
    for f in rep.findings.iter().filter(|f| f.code == "malware") {
        // detail は「定義名 場所」
        let path = f.detail.split_once(' ').map(|x| x.1).unwrap_or("");
        let owner = pkgs.iter().find(|p| p.name == f.subject);
        let kind = classify(path, owner.map(|p| p.system));
        let g = match kind {
            Kind::UserApp => &mut user,
            Kind::SystemApp => &mut system,
            Kind::Framework => &mut framework,
            Kind::Unknown => &mut unknown,
        };
        g.any = true;
        g.high |= f.confidence == Some("high");
        if kind != Kind::Framework && f.subject != "framework" {
            g.names.insert(f.subject.clone());
        }
        g.updated |= kind == Kind::SystemApp && path.starts_with("/data/app/");
    }
    let mut put = |code: &'static str, g: &Group| {
        if !g.any {
            return;
        }
        let mut detail: Vec<String> = Vec::new();
        if g.updated {
            detail.push("updated".into());
        }
        for n in &g.names {
            let inst = pkgs.iter().find(|p| &p.name == n).map(|p| p.installer.as_str()).unwrap_or("");
            let inst: String = inst.chars().filter(|c| !c.is_control()).collect();
            detail.push(format!("{n}\t{inst}"));
        }
        let finding = crate::Finding {
            level: Level::Info,
            code,
            subject: g.names.iter().cloned().collect::<Vec<_>>().join(","),
            detail: detail.join("\n"),
            confidence: Some(if g.high { "high" } else { "medium" }),
        };
        rep.findings.push(finding);
    };
    put("advice_user_app", &user);
    put("advice_system_app", &system);
    put("advice_framework", &framework);
    put("advice_unknown_place", &unknown);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(name: &str, system: bool, installer: &str) -> Package {
        Package { name: name.into(), path: String::new(), system, installer: installer.into() }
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

    fn rep_with(hits: &[(&str, &str, &'static str)]) -> Report {
        let mut r = Report::default();
        for (owner, path, conf) in hits {
            r.add_malware(owner, "Sig.X", path, conf);
        }
        r
    }

    fn codes(r: &Report) -> Vec<&'static str> {
        r.findings.iter().filter(|f| is_advice(f.code)).map(|f| f.code).collect()
    }

    fn adv<'a>(r: &'a Report, code: &str) -> &'a crate::Finding {
        r.findings.iter().find(|f| f.code == code).unwrap()
    }

    #[test]
    fn no_hits_no_advice() {
        let mut r = Report::default();
        r.add(Level::Info, "sideloaded", "com.a", "unknown");
        add_advice(&mut r, &[pk("com.a", false, "")]);
        assert!(codes(&r).is_empty());
    }

    #[test]
    fn one_advice_per_kind_with_confidence() {
        let mut r = rep_with(&[
            ("com.a", "/data/app/x/com.a-1/base.apk", "medium"),
            ("com.a", "/data/app/x/com.a-1/split_x.apk", "high"),
            ("com.b", "/data/app/y/com.b-1/base.apk", "medium"),
            ("com.sys", "/system/app/S/S.apk", "medium"),
            ("framework", "/system/lib64/libandroid_runtime.so", "high"),
            ("framework", "/system/bin/app_process64", "medium"),
        ]);
        let pkgs = [pk("com.a", false, "com.android.vending"), pk("com.b", false, ""), pk("com.sys", true, "")];
        add_advice(&mut r, &pkgs);
        assert_eq!(codes(&r), vec!["advice_user_app", "advice_system_app", "advice_framework"]);
        let u = adv(&r, "advice_user_app");
        assert_eq!(u.subject, "com.a,com.b");
        assert_eq!(u.confidence, Some("high"));
        assert_eq!(u.detail, "com.a\tcom.android.vending\ncom.b\t");
        assert_eq!(adv(&r, "advice_system_app").confidence, Some("medium"));
        assert_eq!(adv(&r, "advice_framework").confidence, Some("high"));
    }

    #[test]
    fn updated_system_app_and_unknown_place() {
        let mut r = rep_with(&[("com.g", "/data/app/x/com.g-1/base.apk", "high")]);
        add_advice(&mut r, &[pk("com.g", true, "")]);
        assert!(adv(&r, "advice_system_app").detail.starts_with("updated\n"));
        let mut r = rep_with(&[("com.q", "/weird/path.apk", "medium")]);
        add_advice(&mut r, &[pk("com.q", false, "")]);
        assert_eq!(codes(&r), vec!["advice_unknown_place"]);
        assert_eq!(adv(&r, "advice_unknown_place").subject, "com.q");
    }

    #[test]
    fn advice_sorts_after_danger_and_is_in_json_and_not_counted() {
        let mut r = Report::default();
        r.add(Level::Warn, "accessibility", "com.w", "");
        r.add_malware("com.a", "Sig.X", "/data/app/x/com.a-1/base.apk", "high");
        r.add(Level::Danger, "build_insecure", "", "");
        add_advice(&mut r, &[pk("com.a", false, "")]);
        let order: Vec<&str> = r.sorted_findings().iter().map(|f| f.code).collect();
        assert_eq!(order, vec!["malware", "build_insecure", "advice_user_app", "accessibility"]);
        assert_eq!((r.count(Level::Danger), r.count(Level::Info)), (2, 0));
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.contains("\"code\":\"advice_user_app\"") && j.contains("\"subject\":\"com.a\""));
        assert!(j.contains("\"code\":\"malware\"") && j.contains("\"confidence\":\"high\""));
        // 当たり以外の finding には confidence を出さない
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        let acc = v["findings"].as_array().unwrap().iter().find(|f| f["code"] == "accessibility").unwrap();
        assert!(acc.get("confidence").is_none());
    }
}
