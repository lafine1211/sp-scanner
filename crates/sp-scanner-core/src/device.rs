//! 端末の情報、入っているアプリ、ファイルの場所と大きさ。adb の呼び出しはまとめて少なくする。

use crate::adb::Shell;
use std::collections::BTreeMap;

pub const PROPS: &[&str] = &[
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.model",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.build.tags",
    "ro.build.type",
    "ro.debuggable",
    "ro.secure",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.product.cpu.abi",
];

/// すべてのアプリの起動に使う Android 本体のファイル(書き換えられても、アプリの一覧には出てこない)。
/// デフォルトの調べ方では、この少数だけを調べる(時間が伸びすぎないように)。
pub const FRAMEWORK_FILES: &[&str] = &[
    "/system/lib64/libandroid_runtime.so",
    "/system/lib/libandroid_runtime.so",
    "/system/bin/app_process64",
    "/system/bin/app_process32",
];

/// ネイティブのライブラリを置く場所。
pub const LIB_DIRS: &[&str] = &[
    "/system/lib64", "/system/lib", "/system_ext/lib64", "/system_ext/lib", "/vendor/lib64", "/vendor/lib",
    "/product/lib64", "/product/lib", "/odm/lib64", "/odm/lib",
];

/// 実行ファイルを置く場所。
pub const BIN_DIRS: &[&str] = &["/system/bin", "/system_ext/bin", "/vendor/bin", "/product/bin", "/odm/bin"];

/// init の設定(init*.rc)を置く場所。
pub const RC_DIRS: &[&str] = &["/system/etc/init", "/system_ext/etc/init", "/vendor/etc/init", "/product/etc/init", "/odm/etc/init"];

/// デフォルトで調べる、主要なネイティブライブラリ(/system の下の lib と lib64)。
pub const CORE_LIBS: &[&str] = &[
    "libandroid_runtime.so", "libandroid_servers.so", "libart.so", "libbinder.so", "libc.so", "libcutils.so", "libutils.so",
];

/// デフォルトで調べる、主要な実行ファイルと init の設定。
pub const CORE_BINS: &[&str] = &[
    "/system/bin/app_process64", "/system/bin/app_process32", "/system/bin/init", "/system/bin/linker64", "/system/bin/linker",
    "/system/bin/servicemanager", "/system/bin/vold", "/system/bin/netd", "/system/bin/toybox",
    "/init.rc", "/system/etc/init/hw/init.rc", "/vendor/etc/init/hw/init.rc",
];

/// 調べるファイルの種類。ClamAV に読ませる定義と、読めなかったときの報告を分けるために使う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// APK、jar など(Android 向けの定義だけで調べる)
    App,
    /// ネイティブのライブラリと実行ファイル(ELF 向けの定義も使う)
    Native,
    /// init の設定などの文字のファイル
    Config,
}

pub fn file_kind(path: &str) -> FileKind {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.ends_with(".rc") {
        FileKind::Config
    } else if name.ends_with(".so") || path.contains("/bin/") || path.starts_with("/system/bin") {
        FileKind::Native
    } else {
        FileKind::App
    }
}

pub fn read_props(sh: &dyn Shell) -> BTreeMap<String, String> {
    let out = sh.shell("getprop", 30);
    let mut all = BTreeMap::new();
    for line in out.lines() {
        // [key]: [value]
        if let Some(rest) = line.strip_prefix('[') {
            if let Some((k, v)) = rest.split_once("]: [") {
                all.insert(k.to_string(), v.trim_end_matches(']').to_string());
            }
        }
    }
    PROPS.iter().map(|k| (k.to_string(), all.get(*k).cloned().unwrap_or_default())).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub path: String,
    pub system: bool,
    pub installer: String,
}

/// システムのアプリを先に、名前の順で。
pub fn list_packages(sh: &dyn Shell) -> Vec<Package> {
    let mut pkgs: BTreeMap<String, Package> = BTreeMap::new();
    for (flag, system) in [("-s", true), ("-3", false)] {
        let out = sh.shell(&format!("pm list packages -f -i {flag}"), 120);
        for line in out.lines() {
            if let Some(p) = parse_package_line(line.trim(), system) {
                pkgs.insert(p.name.clone(), p);
            }
        }
    }
    let mut v: Vec<Package> = pkgs.into_values().collect();
    v.sort_by(|a, b| (!a.system, &a.name).cmp(&(!b.system, &b.name)));
    v
}

/// `package:/data/app/x/base.apk=com.x  installer=com.android.vending`
fn parse_package_line(line: &str, system: bool) -> Option<Package> {
    let rest = line.strip_prefix("package:")?;
    let mut fields = rest.split_whitespace();
    let path_name = fields.next()?;
    // APK の場所にも「=」が入ることがある(/data/app/~~abc==/...)ので、最後の「.apk=」で分ける
    let idx = path_name.rfind(".apk=")?;
    let path = &path_name[..idx + 4];
    let name = &path_name[idx + 5..];
    let installer = fields
        .find_map(|f| f.strip_prefix("installer="))
        .filter(|i| *i != "null")
        .unwrap_or("")
        .to_string();
    Some(Package { name: name.into(), path: path.into(), system, installer })
}

/// 分割 APK も含めた、アプリごとの APK の場所。1 回の adb で、まとめて pm path を流す。
pub fn apk_paths(sh: &dyn Shell, pkgs: &[Package]) -> BTreeMap<String, Vec<String>> {
    let mut result: BTreeMap<String, Vec<String>> = pkgs.iter().map(|p| (p.name.clone(), Vec::new())).collect();
    for part in pkgs.chunks(60) {
        let cmd = part
            .iter()
            .map(|p| format!("echo '#{0}'; pm path '{0}'", p.name))
            .collect::<Vec<_>>()
            .join("; ");
        let mut current: Option<String> = None;
        for line in sh.shell(&cmd, 300).lines() {
            let line = line.trim();
            if let Some(n) = line.strip_prefix('#') {
                current = Some(n.to_string());
            } else if let (Some(p), Some(c)) = (line.strip_prefix("package:"), current.as_ref()) {
                if let Some(v) = result.get_mut(c) {
                    v.push(p.to_string());
                }
            }
        }
    }
    for p in pkgs {
        let v = result.get_mut(&p.name).expect("inserted");
        if v.is_empty() {
            v.push(p.path.clone());
        }
    }
    result
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// 端末の上の、読めるファイルの大きさ(読めないファイルは入らない)。1 回の adb で、まとめて流す。
pub fn remote_sizes(sh: &dyn Shell, paths: &[String]) -> BTreeMap<String, u64> {
    let mut sizes = BTreeMap::new();
    for part in paths.chunks(150) {
        let args = part.iter().map(|p| quote(p)).collect::<Vec<_>>().join(" ");
        let cmd = format!("for f in {args}; do [ -r \"$f\" ] && stat -c '%s %n' \"$f\"; done 2>/dev/null");
        for line in sh.shell(&cmd, 120).lines() {
            if let Some((size, name)) = line.trim().split_once(' ') {
                if let Ok(n) = size.parse::<u64>() {
                    sizes.insert(name.to_string(), n);
                }
            }
        }
    }
    sizes
}

/// 端末の上で計算した MD5(ファイルは送らない)。1 回の adb で、まとめて md5sum を流す。
pub fn remote_md5(sh: &dyn Shell, paths: &[String]) -> BTreeMap<String, String> {
    let mut sums = BTreeMap::new();
    for part in paths.chunks(20) {
        let args = part.iter().map(|p| quote(p)).collect::<Vec<_>>().join(" ");
        for line in sh.shell(&format!("md5sum {args} 2>/dev/null"), 900).lines() {
            if let Some((sum, name)) = line.trim().split_once(char::is_whitespace) {
                if sum.len() == 32 {
                    sums.insert(name.trim().to_string(), sum.to_string());
                }
            }
        }
    }
    sums
}

/// 端末の上の sha256sum(toybox)が使えるか。
pub fn has_sha256sum(sh: &dyn Shell) -> bool {
    let out = sh.shell("echo -n a | sha256sum 2>/dev/null", 20);
    out.starts_with("ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")
}

/// 端末の上で計算した SHA-256(ファイルは送らない)。端末に sha256sum がなければ、ファイルを
/// 流してホストで計算する(端末には何も書かない)。
pub fn remote_sha256(sh: &dyn Shell, paths: &[String], device_has_sha256sum: bool) -> BTreeMap<String, String> {
    let mut sums = BTreeMap::new();
    if device_has_sha256sum {
        for part in paths.chunks(20) {
            let args = part.iter().map(|p| quote(p)).collect::<Vec<_>>().join(" ");
            for line in sh.shell(&format!("sha256sum {args} 2>/dev/null"), 900).lines() {
                if let Some((sum, name)) = line.trim().split_once(char::is_whitespace) {
                    if sum.len() == 64 {
                        sums.insert(name.trim().to_string(), sum.to_string());
                    }
                }
            }
        }
    }
    for p in paths {
        if !sums.contains_key(p) {
            if let Some(h) = sh.sha256_stream(p, 900) {
                sums.insert(p.clone(), h);
            }
        }
    }
    sums
}

/// どのハッシュを求めるか。
#[derive(Debug, Clone, Copy, Default)]
pub struct Want {
    pub md5: bool,
    pub sha256: bool,
    pub device_sha256sum: bool,
}

/// ファイルごとの MD5 と SHA-256(求められたものだけ)。
pub fn remote_hashes(sh: &dyn Shell, paths: &[String], want: Want) -> BTreeMap<String, crate::clam::Hashes> {
    let mut out: BTreeMap<String, crate::clam::Hashes> = BTreeMap::new();
    if want.md5 {
        for (p, h) in remote_md5(sh, paths) {
            out.entry(p).or_default().md5 = Some(h);
        }
    }
    if want.sha256 {
        for (p, h) in remote_sha256(sh, paths, want.device_sha256sum) {
            out.entry(p).or_default().sha256 = Some(h);
        }
    }
    out
}

fn find_in(sh: &dyn Shell, cmd: &str, ends: &[&str]) -> Vec<String> {
    sh.shell(cmd, 120)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/') && ends.iter().any(|e| e.is_empty() || l.ends_with(e)))
        .map(String::from)
        .collect()
}

/// アプリの起動に使う Android 本体のファイル。
/// - デフォルト(`deep` が false):主要なネイティブライブラリ(/system の lib と lib64)、主要な実行ファイル、
///   主要な init の設定だけ。
/// - ディープ:/system/framework の jar のすべてと、`LIB_DIRS` の .so のすべて(2 階層まで。/vendor/lib64/hw など)、
///   `BIN_DIRS` の実行ファイルのうち、ほかのコマンドへの別名(リンク)でないもの、`RC_DIRS` と / の init*.rc。
pub fn framework_files(sh: &dyn Shell, deep: bool) -> Vec<String> {
    let mut files: Vec<String> = Vec::new();
    if deep {
        files.extend(find_in(sh, "ls /system/framework/*.jar 2>/dev/null", &[".jar"]));
        let libs = LIB_DIRS.join(" ");
        files.extend(find_in(sh, &format!("find {libs} -maxdepth 2 -type f -name '*.so' 2>/dev/null"), &[".so"]));
        let bins = BIN_DIRS.join(" ");
        files.extend(find_in(sh, &format!("find {bins} -maxdepth 1 -type f 2>/dev/null"), &[""]));
        let rcs = RC_DIRS.join(" ");
        files.extend(find_in(sh, &format!("find {rcs} -maxdepth 2 -type f -name '*.rc' 2>/dev/null; ls /init*.rc 2>/dev/null"), &[".rc"]));
    }
    let mut want: Vec<String> = FRAMEWORK_FILES.iter().map(|s| s.to_string()).collect();
    want.extend(CORE_BINS.iter().map(|s| s.to_string()));
    for d in ["/system/lib64", "/system/lib"] {
        want.extend(CORE_LIBS.iter().map(|l| format!("{d}/{l}")));
    }
    let probe = want.iter().map(|f| format!("[ -r {f} ] && echo {f}")).collect::<Vec<_>>().join("; ");
    for l in sh.shell(&probe, 30).lines() {
        let l = l.trim();
        if want.iter().any(|w| w == l) {
            files.push(l.to_string());
        }
    }
    files.sort();
    files.dedup();
    files
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    /// 命令の頭で返す内容を決める、試験用の偽物。
    pub struct FakeShell {
        pub replies: Vec<(&'static str, String)>,
        pub calls: RefCell<Vec<String>>,
        /// ホストで計算させる SHA-256(パス、結果)
        pub streams: Vec<(&'static str, &'static str)>,
    }

    impl FakeShell {
        pub fn new(replies: &[(&'static str, &str)]) -> Self {
            Self { replies: replies.iter().map(|(k, v)| (*k, v.to_string())).collect(), calls: RefCell::new(vec![]), streams: vec![] }
        }
    }

    impl Shell for FakeShell {
        fn shell(&self, command: &str, _t: u64) -> String {
            self.calls.borrow_mut().push(command.to_string());
            self.replies.iter().find(|(k, _)| command.starts_with(k)).map(|(_, v)| v.clone()).unwrap_or_default()
        }

        fn sha256_stream(&self, path: &str, _t: u64) -> Option<String> {
            self.streams.iter().find(|(p, _)| *p == path).map(|(_, h)| h.to_string())
        }
    }

    #[test]
    fn packages_read_path_name_installer() {
        let sh = FakeShell::new(&[
            ("pm list packages -f -i -s", "package:/system/app/Foo/Foo.apk=com.foo  installer=null\npackage:/system/priv-app/Bar/Bar.apk=com.bar.x  installer=null\n"),
            ("pm list packages -f -i -3", "package:/data/app/~~a==/com.ev-1/base.apk=com.ev  installer=com.android.vending\n"),
        ]);
        let p = list_packages(&sh);
        let got: Vec<_> = p.iter().map(|p| (p.name.as_str(), p.system, p.installer.as_str())).collect();
        assert_eq!(got, vec![("com.bar.x", true, ""), ("com.foo", true, ""), ("com.ev", false, "com.android.vending")]);
        assert_eq!(p[2].path, "/data/app/~~a==/com.ev-1/base.apk");
    }

    #[test]
    fn apk_paths_and_sizes_are_batched() {
        let sh = FakeShell::new(&[
            ("echo '#com.a'", "#com.a\npackage:/data/app/a/base.apk\npackage:/data/app/a/split_x.apk\n#com.b\n"),
            ("for f in", "100 /data/app/a/base.apk\n20 /data/app/a/split_x.apk\n"),
            ("md5sum", "0123456789abcdef0123456789abcdef  /data/app/a/base.apk\n"),
        ]);
        let pkgs = vec![
            Package { name: "com.a".into(), path: "/x".into(), system: false, installer: String::new() },
            Package { name: "com.b".into(), path: "/system/app/B/B.apk".into(), system: true, installer: String::new() },
        ];
        let paths = apk_paths(&sh, &pkgs);
        assert_eq!(paths["com.a"], vec!["/data/app/a/base.apk", "/data/app/a/split_x.apk"]);
        assert_eq!(paths["com.b"], vec!["/system/app/B/B.apk"]);
        assert_eq!(sh.calls.borrow().len(), 1);
        let sizes = remote_sizes(&sh, &paths["com.a"]);
        assert_eq!(sizes["/data/app/a/base.apk"], 100);
        assert_eq!(sizes["/data/app/a/split_x.apk"], 20);
        let sums = remote_md5(&sh, &paths["com.a"]);
        assert_eq!(sums["/data/app/a/base.apk"], "0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn props_are_read_from_getprop() {
        let sh = FakeShell::new(&[("getprop", "[ro.product.model]: [A001]\n[ro.build.tags]: [test-keys]\n[other]: [x]\n")]);
        let p = read_props(&sh);
        assert_eq!(p["ro.product.model"], "A001");
        assert_eq!(p["ro.build.tags"], "test-keys");
        assert_eq!(p["ro.secure"], "");
        assert!(!p.contains_key("other"));
    }

    #[test]
    fn sha256_on_device_or_streamed_to_host() {
        let sha_a = "a".repeat(64);
        let reply = format!("{sha_a}  /data/a.apk\n");
        let mut sh = FakeShell::new(&[("sha256sum", reply.as_str())]);
        sh.streams = vec![("/data/b.apk", "bb")];
        // 端末に sha256sum がある:端末の分は端末で、返らなかったものはホストで
        let paths = vec!["/data/a.apk".to_string(), "/data/b.apk".to_string(), "/data/c.apk".to_string()];
        let got = remote_sha256(&sh, &paths, true);
        assert_eq!(got["/data/a.apk"], sha_a);
        assert_eq!(got["/data/b.apk"], "bb");
        assert!(!got.contains_key("/data/c.apk"));
        // 端末に sha256sum がない:端末のコマンドは呼ばず、ホストで計算する
        let sh2 = FakeShell { streams: vec![("/data/b.apk", "bb")], ..FakeShell::new(&[]) };
        let got = remote_sha256(&sh2, &paths, false);
        assert_eq!(got.len(), 1);
        assert!(sh2.calls.borrow().is_empty());
        // 端末の sha256sum の有無の確かめ
        let ok = FakeShell::new(&[("echo -n a", "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb  -\n")]);
        assert!(has_sha256sum(&ok));
        assert!(!has_sha256sum(&FakeShell::new(&[("echo -n a", "sha256sum: not found")])));
    }

    #[test]
    fn hashes_ask_only_for_what_is_wanted() {
        let sh = FakeShell::new(&[("md5sum", "0123456789abcdef0123456789abcdef  /x.so\n")]);
        let p = vec!["/x.so".to_string()];
        let h = remote_hashes(&sh, &p, Want { md5: true, sha256: false, device_sha256sum: false });
        assert_eq!(h["/x.so"].md5.as_deref(), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(h["/x.so"].sha256, None);
        assert_eq!(sh.calls.borrow().len(), 1);
    }

    #[test]
    fn kinds_by_path() {
        assert_eq!(file_kind("/vendor/lib64/hw/camera.so"), FileKind::Native);
        assert_eq!(file_kind("/system/bin/app_process64"), FileKind::Native);
        assert_eq!(file_kind("/vendor/bin/hw/android.hardware.x"), FileKind::Native);
        assert_eq!(file_kind("/system/etc/init/hw/init.rc"), FileKind::Config);
        assert_eq!(file_kind("/data/app/x/base.apk"), FileKind::App);
        assert_eq!(file_kind("/system/framework/services.jar"), FileKind::App);
    }

    #[test]
    fn framework_files_default_is_few_and_deep_lists_more() {
        let readable = "/system/lib64/libandroid_runtime.so\n/system/lib64/libc.so\n/system/bin/app_process64\n/init.rc\n";
        let sh = FakeShell::new(&[("[ -r", readable)]);
        let d = framework_files(&sh, false);
        assert_eq!(d, vec!["/init.rc", "/system/bin/app_process64", "/system/lib64/libandroid_runtime.so", "/system/lib64/libc.so"]);
        // デフォルトは、一覧を作る find も ls も呼ばない
        assert_eq!(sh.calls.borrow().len(), 1);
        let sh = FakeShell::new(&[
            ("[ -r", readable),
            ("ls /system/framework", "/system/framework/services.jar\n"),
            ("find /system/lib64", "/vendor/lib64/hw/gralloc.so\n/system_ext/lib64/libx.so\nnoise\n"),
            ("find /system/bin", "/system/bin/mytool\n/vendor/bin/hw/svc\n"),
            ("find /system/etc/init", "/vendor/etc/init/a.rc\n"),
        ]);
        let d = framework_files(&sh, true);
        for want in [
            "/system/framework/services.jar",
            "/vendor/lib64/hw/gralloc.so",
            "/system_ext/lib64/libx.so",
            "/system/bin/mytool",
            "/vendor/bin/hw/svc",
            "/vendor/etc/init/a.rc",
            "/system/lib64/libc.so",
        ] {
            assert!(d.iter().any(|f| f == want), "{want} {d:?}");
        }
        assert!(!d.iter().any(|f| f == "noise"));
    }
}
