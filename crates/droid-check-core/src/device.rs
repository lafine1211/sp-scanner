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
pub const FRAMEWORK_FILES: &[&str] = &[
    "/system/lib64/libandroid_runtime.so",
    "/system/lib/libandroid_runtime.so",
    "/system/bin/app_process64",
    "/system/bin/app_process32",
];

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

/// アプリの起動に使う Android 本体のファイル。`all_jars` なら /system/framework の jar もすべて。
pub fn framework_files(sh: &dyn Shell, all_jars: bool) -> Vec<String> {
    let mut files = Vec::new();
    if all_jars {
        for l in sh.shell("ls /system/framework/*.jar 2>/dev/null", 20).lines() {
            if l.trim().ends_with(".jar") {
                files.push(l.trim().to_string());
            }
        }
    }
    let probe = FRAMEWORK_FILES.iter().map(|f| format!("[ -r {f} ] && echo {f}")).collect::<Vec<_>>().join("; ");
    for l in sh.shell(&probe, 20).lines() {
        if FRAMEWORK_FILES.contains(&l.trim()) {
            files.push(l.trim().to_string());
        }
    }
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
    }

    impl FakeShell {
        pub fn new(replies: &[(&'static str, &str)]) -> Self {
            Self { replies: replies.iter().map(|(k, v)| (*k, v.to_string())).collect(), calls: RefCell::new(vec![]) }
        }
    }

    impl Shell for FakeShell {
        fn shell(&self, command: &str, _t: u64) -> String {
            self.calls.borrow_mut().push(command.to_string());
            self.replies.iter().find(|(k, _)| command.starts_with(k)).map(|(_, v)| v.clone()).unwrap_or_default()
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
}
