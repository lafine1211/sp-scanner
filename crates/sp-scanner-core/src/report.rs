//! 見つかったことと、調べた結果のまとめ。

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Danger,
    Warn,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub level: Level,
    pub code: &'static str,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub mode: String,
    pub device: BTreeMap<String, String>,
    pub findings: Vec<Finding>,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub skipped_files: u64,
    pub signatures: u64,
    /// ELF 向けの定義の件数(ネイティブのファイルにだけ使う)
    pub signatures_elf: u64,
    /// 利用者の追加の定義の件数
    pub signatures_extra: u64,
    pub seconds: f64,
}

impl Report {
    pub fn add(&mut self, level: Level, code: &'static str, subject: impl Into<String>, detail: impl Into<String>) {
        self.findings.push(Finding { level, code, subject: subject.into(), detail: detail.into() });
    }

    pub fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level && !crate::advice::is_advice(f.code)).count()
    }

    /// 危険、注意、確認の順に並べる(同じ段のなかは見つけた順)。対処の案内は、危険の段の最後に置く。
    pub fn sorted_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.findings.iter().collect();
        v.sort_by_key(|f| if crate::advice::is_advice(f.code) { (Level::Danger, 1) } else { (f.level, 0) });
        v
    }
}
