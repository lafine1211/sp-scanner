//! 外のコマンドを、時間の上限つきで動かす。

use crate::{CheckError, Result};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// `args[0]` を動かし、終わるか `timeout` が来るまで待つ。時間が来たら止めて `timeout` の失敗を返す。
pub fn run(args: &[&str], timeout: Duration, cwd: Option<&std::path::Path>) -> Result<Output> {
    let mut cmd = Command::new(args[0]);
    cmd.args(&args[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CheckError::new("missing_tool", args[0])
        } else {
            CheckError::new("command_failed", format!("{}: {e}", args[0]))
        }
    })?;
    // 出力を別のスレッドで読む(読まないと、出力が多いときに子が止まる)
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.read_to_end(&mut v);
        v
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CheckError::new("timeout", args.iter().take(4).copied().collect::<Vec<_>>().join(" ")));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(CheckError::new("command_failed", e.to_string())),
        }
    };
    let stdout = String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned();
    Ok(Output { status: status.code().unwrap_or(-1), stdout, stderr })
}
