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
    /// 当たり(`malware`)の確かさ。`high` はファイル全体のハッシュの一致、`medium` はバイト列や論理署名の一致
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<&'static str>,
    /// 対処の案内(`advice_*`)の「判断の材料」。機械で読める形(`detail` の意味は変えない)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<crate::advice::Evidence>,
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
        self.findings.push(Finding { level, code, subject: subject.into(), detail: detail.into(), confidence: None, evidence: None });
    }

    pub fn add_malware(&mut self, owner: &str, sig: &str, remote: &str, confidence: &'static str) {
        self.findings.push(Finding { level: Level::Danger, code: "malware", subject: owner.into(), detail: format!("{sig} {remote}"), confidence: Some(confidence), evidence: None });
    }

    pub fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level && !crate::advice::is_advice(f.code)).count()
    }

    /// 危険、注意、確認の順に並べる。同じ段のなかは、重要なもの(/data/app/ にあるシステムのアプリ、
    /// 署名も名前も見慣れないもの)を先に、まとめた行を後ろに。それ以外は見つけた順。
    /// 対処の案内は、危険の段の最後に置く。
    pub fn sorted_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.findings.iter().collect();
        v.sort_by_key(|f| if crate::advice::is_advice(f.code) { (Level::Danger, u8::MAX) } else { (f.level, rank(f.code)) });
        v
    }
}

fn rank(code: &str) -> u8 {
    match code {
        "unusual_system_app_updated" => 0,
        "unusual_system_app" => 1,
        "unusual_system_app_platform_signed" | "unusual_system_app_overlay" => 3,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn important_unusual_rows_come_before_grouped_rows() {
        let mut r = Report::default();
        r.add(Level::Info, "unusual_system_app_overlay", "(2) a, b", "");
        r.add(Level::Info, "sideloaded", "x", "");
        r.add(Level::Info, "unusual_system_app", "c", "/vendor/c.apk");
        r.add(Level::Info, "unusual_system_app_platform_signed", "(1) d", "");
        r.add(Level::Info, "unusual_system_app_updated", "e", "/data/app/e.apk");
        r.add(Level::Warn, "accessibility", "w", "");
        let codes: Vec<_> = r.sorted_findings().iter().map(|f| f.code).collect();
        assert_eq!(
            codes,
            vec![
                "accessibility",
                "unusual_system_app_updated",
                "unusual_system_app",
                "sideloaded",
                "unusual_system_app_overlay",
                "unusual_system_app_platform_signed"
            ]
        );
    }
}
