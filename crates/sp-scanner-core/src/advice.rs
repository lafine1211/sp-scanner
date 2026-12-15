//! 当たりが出たときの対処の案内。表示だけで、隔離・駆除・アンインストールは自動では行わない。
//!
//! 当たったファイルの場所を、利用者のアプリ、システムのアプリ、Android 本体の 3 つに分け、種類ごとに
//! 1 回ずつ、結果の最後に案内の finding(`advice_*`)を足す。

use crate::adb::Shell;
use crate::checks::AppFacts;
use crate::device::Package;
use crate::report::{Level, Report};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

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

/// 判断の材料のうち、当たったファイル 1 つ。`location` は当たった場所(ZIP の中は「パス!エントリ」)、
/// `sha256` は、そのファイル(ZIP の中のエントリなら APK 全体)の SHA-256。取れなければ None。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvFile {
    pub location: String,
    pub package: String,
    pub signature: String,
    pub confidence: &'static str,
    pub sha256: Option<String>,
}

/// 判断の材料のうち、持ち主のアプリ。`installer` が空なら不明。`permissions` は注意の要る権限(短い名前)、
/// `special_access` はユーザー補助(`accessibility`)、通知の読み取り(`notification_listener`)、
/// 端末の管理(`device_admin`)、ほかのアプリを入れる許可(`install_unknown_apps`)。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvApp {
    pub package: String,
    pub version: Option<String>,
    pub installer: String,
    pub system: bool,
    /// システムのアプリで、/data/app/ の更新版が使われている
    pub updated: bool,
    pub permissions: Vec<String>,
    pub special_access: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// 当たった定義の名前(重複なし)
    pub signatures: Vec<String>,
    pub files: Vec<EvFile>,
    pub apps: Vec<EvApp>,
}

impl Evidence {
    /// そのアプリの当たりに、確かさ high があるか。
    pub fn app_is_high(&self, package: &str) -> bool {
        self.files.iter().any(|f| f.package == package && f.confidence == "high")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    InstallerNotPlay,
    InstallerUnknown,
    SensitivePermissions,
}

/// 判断の目安の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// 取り除く。理由が空なら、確かさ high(判断は要らない)
    Remove(Vec<Reason>),
    /// 取り除く理由がない。SHA-256 をほかの検査サービスで調べる
    VerifyOnline,
    /// 場所が判定できない。持ち主のアプリを入れた覚えがあるかで決める
    AskOwner,
    /// Android 本体。アプリ単位の規則は使わない
    NoRule,
}

pub const PLAY_STORE: &str = "com.android.vending";

pub fn kind_of_code(code: &str) -> Kind {
    match code {
        "advice_user_app" => Kind::UserApp,
        "advice_system_app" => Kind::SystemApp,
        "advice_framework" => Kind::Framework,
        _ => Kind::Unknown,
    }
}

/// 判断の目安(言い切る規則)。`high` は、そのアプリの当たりに確かさ high があるか。
pub fn decide(kind: Kind, high: bool, app: Option<&EvApp>) -> Decision {
    if kind == Kind::Framework {
        return Decision::NoRule;
    }
    if high {
        return Decision::Remove(vec![]);
    }
    if kind == Kind::Unknown {
        return Decision::AskOwner;
    }
    let mut reasons = Vec::new();
    // 出荷時の領域のシステムのアプリは、入れた元が空なのが普通なので、入れた元は /data/app/ の更新版のときだけ使う
    if kind == Kind::UserApp || app.is_some_and(|a| a.updated) {
        match app.map(|a| a.installer.as_str()) {
            Some(PLAY_STORE) => {}
            Some(i) if !i.is_empty() => reasons.push(Reason::InstallerNotPlay),
            _ => reasons.push(Reason::InstallerUnknown),
        }
    }
    if app.is_some_and(|a| !a.permissions.is_empty() || !a.special_access.is_empty()) {
        reasons.push(Reason::SensitivePermissions);
    }
    if reasons.is_empty() { Decision::VerifyOnline } else { Decision::Remove(reasons) }
}

/// 当たったファイルの場所から、ZIP の中のエントリを除いたパス(APK 全体)。
pub fn file_of(location: &str) -> &str {
    location.split('!').next().unwrap_or(location)
}

/// 案内を足すために、端末から集めるもの。
#[derive(Default)]
pub struct Gathered {
    /// 当たったファイル(APK 全体など)の SHA-256
    pub sha256: BTreeMap<String, String>,
    pub facts: BTreeMap<String, AppFacts>,
}

/// 当たったファイルの SHA-256 と、当たったアプリの版と権限だけを、端末から集める(読み取りだけ)。
pub fn gather(rep: &Report, pkgs: &[Package], sh: &dyn Shell) -> Gathered {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut apps: BTreeSet<&str> = BTreeSet::new();
    for f in rep.findings.iter().filter(|f| f.code == "malware") {
        if let Some((_, loc)) = f.detail.split_once(' ') {
            paths.insert(file_of(loc).to_string());
        }
        if f.subject != "framework" && is_shell_safe(&f.subject) && pkgs.iter().any(|p| p.name == f.subject) {
            apps.insert(&f.subject);
        }
    }
    let mut g = Gathered::default();
    if !paths.is_empty() {
        let paths: Vec<String> = paths.into_iter().collect();
        let want = crate::device::Want { md5: false, sha256: true, device_sha256sum: crate::device::has_sha256sum(sh) };
        for (p, h) in crate::device::remote_hashes(sh, &paths, want) {
            if let Some(s) = h.sha256 {
                g.sha256.insert(p, s);
            }
        }
    }
    for a in apps {
        g.facts.insert(a.to_string(), crate::checks::app_facts(sh, a));
    }
    g
}

/// 当たり(`malware`)があれば、場所の種類ごとに 1 回ずつ案内を足す。案内の確かさ(`confidence`)は、
/// その種類の当たりのうち、いちばん確かなもの。detail は、先頭が `updated`(更新版のとき)、
/// 続く行が「パッケージ名、タブ、入れた元」。判断の材料(`evidence`)のために、当たったファイルの SHA-256 と
/// 当たったアプリの版と権限を、端末から読む(端末には何も書かない)。
pub fn add_advice(rep: &mut Report, pkgs: &[Package], sh: &dyn Shell) {
    let g = if rep.findings.iter().any(|f| f.code == "malware") { gather(rep, pkgs, sh) } else { Gathered::default() };
    add_advice_with(rep, pkgs, &g);
}

const SPECIAL_CODES: [&str; 4] = ["accessibility", "notification_listener", "device_admin", "install_unknown_apps"];

/// `add_advice` の、端末に触れない部分。
pub fn add_advice_with(rep: &mut Report, pkgs: &[Package], g: &Gathered) {
    #[derive(Default)]
    struct Group {
        names: BTreeSet<String>,
        high: bool,
        updated: bool,
        any: bool,
        files: Vec<EvFile>,
    }
    let [mut user, mut system, mut unknown, mut framework] = <[Group; 4]>::default();
    for f in rep.findings.iter().filter(|f| f.code == "malware") {
        // detail は「定義名 場所」
        let (sig, path) = f.detail.split_once(' ').unwrap_or((f.detail.as_str(), ""));
        let owner = pkgs.iter().find(|p| p.name == f.subject);
        let kind = classify(path, owner.map(|p| p.system));
        let gr = match kind {
            Kind::UserApp => &mut user,
            Kind::SystemApp => &mut system,
            Kind::Framework => &mut framework,
            Kind::Unknown => &mut unknown,
        };
        gr.any = true;
        gr.high |= f.confidence == Some("high");
        if kind != Kind::Framework && f.subject != "framework" {
            gr.names.insert(f.subject.clone());
        }
        gr.updated |= kind == Kind::SystemApp && path.starts_with("/data/app/");
        let file = EvFile {
            location: path.to_string(),
            package: f.subject.clone(),
            signature: sig.to_string(),
            confidence: if f.confidence == Some("high") { "high" } else { "medium" },
            sha256: g.sha256.get(file_of(path)).cloned(),
        };
        if !gr.files.contains(&file) {
            gr.files.push(file);
        }
    }
    let special_of = |name: &str| -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for c in SPECIAL_CODES {
            if rep.findings.iter().any(|f| f.code == c && f.subject == name) {
                v.push(c.to_string());
            }
        }
        v
    };
    let mut out: Vec<crate::Finding> = Vec::new();
    let mut put = |code: &'static str, gr: &Group| {
        if !gr.any {
            return;
        }
        let mut detail: Vec<String> = Vec::new();
        if gr.updated {
            detail.push("updated".into());
        }
        let mut apps = Vec::new();
        for n in &gr.names {
            let pkg = pkgs.iter().find(|p| &p.name == n);
            let inst = pkg.map(|p| p.installer.as_str()).unwrap_or("");
            let inst: String = inst.chars().filter(|c| !c.is_control()).collect();
            detail.push(format!("{n}\t{inst}"));
            let facts = g.facts.get(n);
            let system = pkg.is_some_and(|p| p.system);
            let in_data = pkg.is_some_and(|p| p.path.starts_with("/data/")) || gr.files.iter().any(|f| f.package == *n && f.location.starts_with("/data/app/"));
            apps.push(EvApp {
                package: n.clone(),
                version: facts.and_then(|f| f.version.clone()),
                installer: inst,
                system,
                updated: system && in_data,
                permissions: facts
                    .map(|f| {
                        f.granted
                            .iter()
                            .filter(|p| !crate::checks::ORDINARY_PERMISSIONS.contains(&p.as_str()))
                            .map(|p| p.rsplit('.').next().unwrap_or(p).to_string())
                            .collect()
                    })
                    .unwrap_or_default(),
                special_access: special_of(n),
            });
        }
        let signatures: Vec<String> = gr.files.iter().map(|f| f.signature.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        out.push(crate::Finding {
            level: Level::Info,
            code,
            subject: gr.names.iter().cloned().collect::<Vec<_>>().join(","),
            detail: detail.join("\n"),
            confidence: Some(if gr.high { "high" } else { "medium" }),
            evidence: Some(Evidence { signatures, files: gr.files.clone(), apps }),
        });
    };
    put("advice_user_app", &user);
    put("advice_system_app", &system);
    put("advice_framework", &framework);
    put("advice_unknown_place", &unknown);
    rep.findings.extend(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::tests::FakeShell;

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
        add_advice(&mut r, &[pk("com.a", false, "")], &FakeShell::new(&[]));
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
        add_advice(&mut r, &pkgs, &FakeShell::new(&[]));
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
        add_advice(&mut r, &[pk("com.g", true, "")], &FakeShell::new(&[]));
        assert!(adv(&r, "advice_system_app").detail.starts_with("updated\n"));
        let mut r = rep_with(&[("com.q", "/weird/path.apk", "medium")]);
        add_advice(&mut r, &[pk("com.q", false, "")], &FakeShell::new(&[]));
        assert_eq!(codes(&r), vec!["advice_unknown_place"]);
        assert_eq!(adv(&r, "advice_unknown_place").subject, "com.q");
    }

    #[test]
    fn advice_sorts_after_danger_and_is_in_json_and_not_counted() {
        let mut r = Report::default();
        r.add(Level::Warn, "accessibility", "com.w", "");
        r.add_malware("com.a", "Sig.X", "/data/app/x/com.a-1/base.apk", "high");
        r.add(Level::Danger, "build_insecure", "", "");
        add_advice(&mut r, &[pk("com.a", false, "")], &FakeShell::new(&[]));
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

    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const SHA_OK: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb  -\n";

    fn ev<'a>(r: &'a Report, code: &str) -> &'a Evidence {
        adv(r, code).evidence.as_ref().unwrap()
    }

    #[test]
    fn evidence_for_high_and_medium_with_app_facts() {
        let mut r = Report::default();
        r.add_malware("com.a", "Test.Dummy", "/data/app/x/com.a-1/base.apk", "high");
        r.add_malware("com.b", "Test.Part", "/data/app/y/com.b-1/base.apk!classes.dex", "medium");
        r.add_malware("com.b", "Test.Part", "/data/app/y/com.b-1/base.apk!classes2.dex", "medium");
        r.add(Level::Warn, "accessibility", "com.b", "user");
        let mut g = Gathered::default();
        g.sha256.insert("/data/app/x/com.a-1/base.apk".into(), H1.into());
        g.sha256.insert("/data/app/y/com.b-1/base.apk".into(), H2.into());
        g.facts.insert(
            "com.b".into(),
            crate::checks::AppFacts {
                version: Some("2.0".into()),
                granted: ["android.permission.READ_SMS", "android.permission.RECEIVE_BOOT_COMPLETED"].iter().map(|s| s.to_string()).collect(),
                requested: Default::default(),
            },
        );
        add_advice_with(&mut r, &[pk("com.a", false, "com.android.vending"), pk("com.b", false, "")], &g);
        let e = ev(&r, "advice_user_app");
        assert_eq!(e.signatures, vec!["Test.Dummy", "Test.Part"]);
        assert_eq!(e.files.len(), 3);
        assert_eq!(e.files[0].sha256.as_deref(), Some(H1));
        // ZIP のエントリは APK 全体の SHA-256
        assert_eq!(e.files[1].location, "/data/app/y/com.b-1/base.apk!classes.dex");
        assert_eq!(e.files[1].sha256.as_deref(), Some(H2));
        let b = e.apps.iter().find(|a| a.package == "com.b").unwrap();
        assert_eq!((b.version.as_deref(), b.installer.as_str()), (Some("2.0"), ""));
        // 多くのアプリが持つ権限(起動時の受け取り)は数えない
        assert_eq!(b.permissions, vec!["READ_SMS"]);
        assert_eq!(b.special_access, vec!["accessibility"]);
        let a = e.apps.iter().find(|a| a.package == "com.a").unwrap();
        assert_eq!((a.version.clone(), a.installer.as_str(), a.permissions.len()), (None, "com.android.vending", 0));
        assert!(e.app_is_high("com.a") && !e.app_is_high("com.b"));
        // 既存の欄の意味は変えない
        assert_eq!(adv(&r, "advice_user_app").detail, "com.a\tcom.android.vending\ncom.b\t");
        // JSON に出る。当たり以外には evidence を出さない
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        let f = v["findings"].as_array().unwrap().iter().find(|f| f["code"] == "advice_user_app").unwrap();
        assert_eq!(f["evidence"]["files"][0]["sha256"], H1);
        assert_eq!(f["evidence"]["apps"][1]["special_access"][0], "accessibility");
        assert!(v["findings"][0].get("evidence").is_none());
    }

    #[test]
    fn evidence_without_sha_or_facts_and_updated_system_app() {
        let mut r = Report::default();
        r.add_malware("com.g", "Test.Dummy", "/data/app/x/com.g-1/base.apk", "medium");
        r.add_malware("framework", "Test.Dummy", "/system/lib64/libandroid_runtime.so", "medium");
        let mut p = pk("com.g", true, "");
        p.path = "/data/app/x/com.g-1/base.apk".into();
        add_advice_with(&mut r, &[p], &Gathered::default());
        let e = ev(&r, "advice_system_app");
        assert_eq!(e.files[0].sha256, None);
        assert!(e.apps[0].updated && e.apps[0].system && e.apps[0].version.is_none());
        let fw = ev(&r, "advice_framework");
        assert!(fw.apps.is_empty() && fw.files[0].package == "framework");
        // 出荷時の領域
        let mut r = Report::default();
        r.add_malware("com.s", "Test.Dummy", "/system/app/S/S.apk", "medium");
        let mut p = pk("com.s", true, "");
        p.path = "/system/app/S/S.apk".into();
        add_advice_with(&mut r, &[p], &Gathered::default());
        assert!(!ev(&r, "advice_system_app").apps[0].updated);
    }

    #[test]
    fn decision_rules() {
        let app = |inst: &str, perms: bool, special: bool| EvApp {
            package: "com.a".into(),
            version: None,
            installer: inst.into(),
            system: false,
            updated: false,
            permissions: if perms { vec!["READ_SMS".into()] } else { vec![] },
            special_access: if special { vec!["device_admin".into()] } else { vec![] },
        };
        use Decision::*;
        use Reason::*;
        assert_eq!(decide(Kind::UserApp, true, Some(&app(PLAY_STORE, false, false))), Remove(vec![]));
        assert_eq!(decide(Kind::UserApp, false, Some(&app(PLAY_STORE, false, false))), VerifyOnline);
        assert_eq!(decide(Kind::UserApp, false, Some(&app("", false, false))), Remove(vec![InstallerUnknown]));
        assert_eq!(decide(Kind::UserApp, false, Some(&app("com.x.store", false, false))), Remove(vec![InstallerNotPlay]));
        assert_eq!(decide(Kind::UserApp, false, Some(&app(PLAY_STORE, true, false))), Remove(vec![SensitivePermissions]));
        assert_eq!(decide(Kind::SystemApp, false, Some(&app(PLAY_STORE, false, true))), Remove(vec![SensitivePermissions]));
        // 出荷時のシステムのアプリ: 入れた元が空でも、入れた元の規則は使わない
        assert_eq!(decide(Kind::SystemApp, false, Some(&app("", false, false))), VerifyOnline);
        assert_eq!(decide(Kind::SystemApp, false, Some(&app("", true, false))), Remove(vec![SensitivePermissions]));
        assert_eq!(decide(Kind::SystemApp, true, Some(&app("", false, false))), Remove(vec![]));
        // 更新版は、入れた元を使う
        let mut upd = app("", false, false);
        upd.updated = true;
        assert_eq!(decide(Kind::SystemApp, false, Some(&upd)), Remove(vec![InstallerUnknown]));
        upd.installer = PLAY_STORE.into();
        assert_eq!(decide(Kind::SystemApp, false, Some(&upd)), VerifyOnline);
        assert_eq!(decide(Kind::UserApp, false, Some(&app("", true, true))), Remove(vec![InstallerUnknown, SensitivePermissions]));
        assert_eq!(decide(Kind::Framework, true, None), NoRule);
        assert_eq!(decide(Kind::Unknown, false, None), AskOwner);
        assert_eq!(decide(Kind::Unknown, true, None), Remove(vec![]));
    }

    #[test]
    fn gather_computes_sha256_only_for_hits_on_device() {
        let sh = FakeShell::new(&[
            ("echo -n a | sha256sum", SHA_OK),
            ("sha256sum", &format!("{H1}  /data/app/x/com.a-1/base.apk\n")),
            ("dumpsys package com.a", "    versionName=1.2.3\n    runtime permissions:\n      android.permission.CAMERA: granted=true, flags=[ ]\n"),
        ]);
        let mut r = Report::default();
        r.add_malware("com.a", "Test.Dummy", "/data/app/x/com.a-1/base.apk!classes.dex", "medium");
        add_advice(&mut r, &[pk("com.a", false, "com.android.vending"), pk("com.zz", false, "")], &sh);
        let e = ev(&r, "advice_user_app");
        assert_eq!(e.files[0].sha256.as_deref(), Some(H1));
        assert_eq!((e.apps[0].version.as_deref(), e.apps[0].permissions.clone()), (Some("1.2.3"), vec!["CAMERA".to_string()]));
        let calls = sh.calls.borrow();
        // 当たったファイル(APK 全体)だけ。ほかのアプリは調べない
        assert!(calls.iter().any(|c| c.starts_with("sha256sum ") && c.contains("base.apk") && !c.contains('!')));
        assert!(!calls.iter().any(|c| c.contains("com.zz")));
        // 当たりがなければ、端末に何も聞かない
        let sh2 = FakeShell::new(&[]);
        let mut r2 = Report::default();
        add_advice(&mut r2, &[pk("com.a", false, "")], &sh2);
        assert!(sh2.calls.borrow().is_empty());
    }

    #[test]
    fn gather_streams_on_host_when_device_has_no_sha256sum() {
        let mut sh = FakeShell::new(&[("dumpsys package com.a", "")]);
        sh.streams = vec![("/data/app/x/com.a-1/base.apk", H2)];
        let mut r = Report::default();
        r.add_malware("com.a", "Test.Dummy", "/data/app/x/com.a-1/base.apk", "high");
        add_advice(&mut r, &[pk("com.a", false, "")], &sh);
        assert_eq!(ev(&r, "advice_user_app").files[0].sha256.as_deref(), Some(H2));
    }
}
