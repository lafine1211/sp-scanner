#!/usr/bin/env python3
"""USB でつないだ Android を、ネットに出す前に調べる。

- adb(root なし)で、システムの領域と利用者のアプリの APK、Android の土台のファイルを抜き出し、
  ClamAV の Android 向けの定義だけで調べる(定義を全部読むと本体のメモリに入らないため)。
- ビルドの情報、特別な権限を持つアプリ、提供元不明のアプリの許可、メーカーと Google 以外の
  システムのアプリを、定義なしで洗い出す。
- 抜き出したファイルは調べたらすぐ消す。外部のサービスには何も送らない。

使い方:
  droid_check.py scan [--mode quick|user|app|default|deep] [--package NAME ...] [--json]
                                                 つないでいる Android を調べる(既定は default)
  droid_check.py build-db                        ClamAV の定義から Android 向けの定義を作る
  droid_check.py --serve                         標準入出力の JSON の行で操作する(画面のアプリ用)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict

CLAMAV_DB = "/var/lib/clamav"
ANDROID_DB = os.environ.get("DROID_CHECK_DB", os.path.expanduser("~/.local/share/droid-check/db"))
WORK_ROOT = os.environ.get("DROID_CHECK_WORK", "/var/tmp/droid-check")
# 一度に抜き出して調べる量(microSD とメモリを使いすぎないため)
BATCH_BYTES = 256 * 1024 * 1024
# 名前が Android 向けの定義(ClamAV の命名の決まりで Andr. か Android. で始まる)
ANDROID_NAME = re.compile(r"^(Andr|Android)\.")
# Android の土台のうち、全アプリの元になるもの(書き換えられると、アプリの一覧には出てこない)
FRAMEWORK_FILES = [
    "/system/lib64/libandroid_runtime.so",
    "/system/lib/libandroid_runtime.so",
    "/system/bin/app_process64",
    "/system/bin/app_process32",
]
FRAMEWORK_DIRS = ["/system/framework"]
# メーカーと Google 以外のシステムのアプリを探すときに、よくある提供元として扱う接頭辞
COMMON_PREFIXES = (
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
)


class CheckError(Exception):
    """利用者に伝える失敗。code は画面のアプリが言葉に置き換える。"""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------- adb


def run(cmd: list[str], timeout: float = 60, check: bool = True) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        raise CheckError("missing_tool", cmd[0]) from e
    except subprocess.TimeoutExpired as e:
        raise CheckError("timeout", " ".join(cmd[:4])) from e
    if check and r.returncode != 0:
        raise CheckError("command_failed", f"{' '.join(cmd[:4])}: {r.stderr.strip()[:300]}")
    return r.stdout


class Adb:
    def __init__(self, serial: str | None = None):
        self.serial = serial

    def _base(self) -> list[str]:
        return ["adb"] + (["-s", self.serial] if self.serial else [])

    def shell(self, command: str, timeout: float = 60, check: bool = False) -> str:
        return run(self._base() + ["shell", command], timeout=timeout, check=check)

    def pull(self, remote: str, local: str, timeout: float = 600) -> bool:
        try:
            r = subprocess.run(self._base() + ["pull", remote, local], capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0 and os.path.exists(local)


def list_devices() -> list[tuple[str, str]]:
    out = run(["adb", "devices"], timeout=15)
    devs = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devs.append((parts[0], parts[1]))
    return devs


def pick_device() -> str:
    """USB でつないだ 1 台を選ぶ。承認待ちなら、承認を求める。"""
    run(["adb", "start-server"], timeout=30, check=False)
    deadline = time.time() + 5
    devs: list[tuple[str, str]] = []
    while time.time() < deadline:
        devs = [d for d in list_devices() if ":" not in d[0]]  # USB だけ(ネット越しの adb は使わない)
        if devs:
            break
        time.sleep(0.5)
    if not devs:
        raise CheckError("no_device")
    ready = [s for s, st in devs if st == "device"]
    if not ready:
        if any(st == "unauthorized" for _, st in devs):
            raise CheckError("unauthorized")
        raise CheckError("not_ready", ",".join(st for _, st in devs))
    if len(ready) > 1:
        raise CheckError("many_devices", ",".join(ready))
    return ready[0]


# ---------------------------------------------------------------- findings


@dataclass
class Finding:
    level: str  # "danger" | "warn" | "info"
    code: str
    subject: str = ""
    detail: str = ""


@dataclass
class Report:
    device: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    scanned_bytes: int = 0
    skipped_files: int = 0
    signatures: int = 0
    seconds: float = 0.0
    mode: str = "default"

    def add(self, level: str, code: str, subject: str = "", detail: str = "") -> None:
        self.findings.append(Finding(level, code, subject, detail))


PROPS = [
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
]


def read_props(adb: Adb) -> dict:
    out = adb.shell("getprop", timeout=30)
    props = {}
    for m in re.finditer(r"^\[([^\]]+)\]: \[([^\]]*)\]$", out, re.M):
        props[m.group(1)] = m.group(2)
    return {k: props.get(k, "") for k in PROPS}


def check_build(info: dict, rep: Report) -> None:
    if info.get("ro.build.tags") and "release-keys" not in info["ro.build.tags"]:
        # test-keys は、誰でも持っている試験用の鍵で署名されたファームウェア。安い端末に多い
        rep.add("warn", "build_test_keys", info["ro.build.tags"])
    if info.get("ro.build.type") in ("userdebug", "eng"):
        rep.add("warn", "build_debug_type", info["ro.build.type"])
    if info.get("ro.debuggable") == "1":
        rep.add("warn", "build_debuggable")
    if info.get("ro.secure") == "0":
        rep.add("danger", "build_insecure")
    vb = info.get("ro.boot.verifiedbootstate")
    if vb and vb != "green":
        rep.add("warn", "verified_boot", vb)
    if info.get("ro.boot.flash.locked") == "0":
        rep.add("warn", "bootloader_unlocked")
    patch = info.get("ro.build.version.security_patch", "")
    m = re.match(r"(\d{4})-(\d{2})", patch)
    if m:
        now = time.gmtime()
        months = (now.tm_year - int(m.group(1))) * 12 + now.tm_mon - int(m.group(2))
        if months >= 12:
            rep.add("warn", "old_security_patch", patch, str(months))
    elif patch == "":
        rep.add("warn", "no_security_patch")


@dataclass
class Package:
    name: str
    path: str
    system: bool
    installer: str = ""


def list_packages(adb: Adb) -> list[Package]:
    pkgs: dict[str, Package] = {}
    for flag, system in (("-s", True), ("-3", False)):
        out = adb.shell(f"pm list packages -f -i {flag}", timeout=120)
        for line in out.splitlines():
            m = re.match(r"^package:(.+\.apk)=(\S+)(?:\s+installer=(\S+))?", line.strip())
            if m:
                inst = m.group(3) or ""
                pkgs[m.group(2)] = Package(m.group(2), m.group(1), system, "" if inst == "null" else inst)
    return sorted(pkgs.values(), key=lambda p: (not p.system, p.name))


def apk_paths(adb: Adb, pkg: Package) -> list[str]:
    """分割 APK も含めた、そのアプリの APK の場所。"""
    out = adb.shell(f"pm path {pkg.name}", timeout=30)
    paths = [l[len("package:"):].strip() for l in out.splitlines() if l.startswith("package:")]
    return paths or [pkg.path]


def secure_setting(adb: Adb, key: str) -> list[str]:
    v = adb.shell(f"settings get secure {key}", timeout=20).strip()
    if not v or v == "null":
        return []
    return [x for x in re.split(r"[:]", v) if x]


def check_special_access(adb: Adb, pkgs: list[Package], rep: Report) -> None:
    system = {p.name for p in pkgs if p.system}
    for comp in secure_setting(adb, "enabled_accessibility_services"):
        name = comp.split("/")[0]
        rep.add("warn", "accessibility", name, "system" if name in system else "user")
    for comp in secure_setting(adb, "enabled_notification_listeners"):
        name = comp.split("/")[0]
        rep.add("info" if name in system else "warn", "notification_listener", name)
    out = adb.shell("dumpsys device_policy", timeout=30)
    for m in re.finditer(r"ComponentInfo\{([^/}]+)/", out):
        rep.add("warn", "device_admin", m.group(1), "system" if m.group(1) in system else "user")
    out = adb.shell("cmd appops query-op --user 0 REQUEST_INSTALL_PACKAGES allow", timeout=30)
    for name in sorted(set(l.strip() for l in out.splitlines() if re.match(r"^[\w.]+$", l.strip()))):
        rep.add("warn" if name in system else "info", "install_unknown_apps", name, "system" if name in system else "user")


def check_unusual_system_apps(info: dict, pkgs: list[Package], rep: Report) -> list[Package]:
    """メーカー名とも Google とも、よくあるチップの会社とも関係のない名前のシステムのアプリ。
    これだけでマルウェアとは言えないので、見直す候補として出す。デフォルトの調査では、これを抜き出す。"""
    brands = {b.lower() for b in (info.get("ro.product.manufacturer", ""), info.get("ro.product.brand", "")) if b}
    found = []
    for p in pkgs:
        if not p.system:
            continue
        n = p.name.lower()
        if n.startswith(COMMON_PREFIXES):
            continue
        if any(b and b in n for b in brands):
            continue
        rep.add("info", "unusual_system_app", p.name, p.path)
        found.append(p)
    return found


# ---------------------------------------------------------------- ClamAV


def build_db(out_dir: str = ANDROID_DB) -> int:
    """ClamAV の定義(main と daily)から、名前が Android 向けの定義だけを抜き出す。"""
    os.makedirs(out_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="droid-check-db-", dir="/var/tmp")
    try:
        files: dict[str, list[str]] = {"hdb": [], "hsb": [], "ldb": [], "ndb": []}
        for cvd in ("main", "daily"):
            src = None
            for ext in ("cvd", "cld"):
                if os.path.exists(f"{CLAMAV_DB}/{cvd}.{ext}"):
                    src = f"{CLAMAV_DB}/{cvd}.{ext}"
            if not src:
                raise CheckError("no_clamav_db", cvd)
            d = os.path.join(work, cvd)
            os.makedirs(d)
            r = subprocess.run(["sigtool", f"--unpack={src}"], cwd=d, capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                raise CheckError("sigtool_failed", r.stderr.strip()[:300])
            for ext in files:
                path = os.path.join(d, f"{cvd}.{ext}")
                if not os.path.exists(path):
                    continue
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if ext in ("hdb", "hsb"):
                            parts = line.split(":")
                            name = parts[2] if len(parts) > 2 else ""
                        elif ext == "ldb":
                            name = line.split(";", 1)[0]
                        else:
                            name = line.split(":", 1)[0]
                        if ANDROID_NAME.match(name):
                            files[ext].append(line if line.endswith("\n") else line + "\n")
        total = 0
        for ext, lines in files.items():
            tmp = os.path.join(out_dir, f".android.{ext}.tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(lines)
            os.replace(tmp, os.path.join(out_dir, f"android.{ext}"))
            total += len(lines)
        return total
    finally:
        shutil.rmtree(work, ignore_errors=True)


def db_signatures(db: str = ANDROID_DB) -> int:
    n = 0
    for ext in ("hdb", "hsb", "ldb", "ndb"):
        try:
            with open(os.path.join(db, f"android.{ext}"), encoding="utf-8", errors="replace") as f:
                n += sum(1 for _ in f)
        except FileNotFoundError:
            pass
    return n


def clamscan(paths: list[str], db: str = ANDROID_DB) -> list[tuple[str, str]]:
    """見つかった (ファイル, 定義の名前)。"""
    if not paths:
        return []
    r = subprocess.run(
        ["clamscan", "--no-summary", "--infected", "--stdout", "-d", db, "--max-filesize=1000M",
         "--max-scansize=2000M", "--"] + paths,
        capture_output=True, text=True, timeout=3600,
    )
    if r.returncode not in (0, 1):
        raise CheckError("clamscan_failed", r.stderr.strip()[:300])
    hits = []
    for line in r.stdout.splitlines():
        m = re.match(r"^(.*): (\S+) FOUND$", line)
        if m:
            hits.append((m.group(1), m.group(2)))
    return hits


# ---------------------------------------------------------------- scan


def remote_size(adb: Adb, path: str) -> int:
    out = adb.shell(f"stat -c %s '{path}'", timeout=20).strip()
    return int(out) if out.isdigit() else 0


# 調べ方。数字が大きいほど、抜き出すファイルが多い
MODES = ("quick", "user", "app", "default", "deep")
MODE_JA = {
    "quick": "クイック(設定と権限だけ。ファイルは抜き出さない)",
    "user": "ユーザー領域のみ(利用者が入れたアプリ)",
    "app": "アプリ検査(選んだアプリ)",
    "default": "デフォルト(利用者のアプリ、見慣れない名前のシステムのアプリ、土台の主なファイル)",
    "deep": "ディープ(システムの領域をすべて)",
}
# アプリ検査で、持っていれば知らせる権限(画面の上に出る、SMS、通話、位置、端末の管理など)
SENSITIVE_PERMISSIONS = (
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
)


def app_details(adb: Adb, pkg: Package, rep: Report) -> None:
    """アプリ検査:版、入れた元、持っている注意の要る権限。"""
    out = adb.shell(f"dumpsys package {pkg.name}", timeout=60)
    version = re.search(r"versionName=(\S+)", out)
    granted = sorted(set(re.findall(r"(android\.permission\.[A-Z_]+): granted=true", out)))
    requested = set(re.findall(r"^\s+(android\.permission\.[A-Z_]+)\s*$", out, re.M))
    rep.add("info", "app_info", pkg.name,
            f"version={version.group(1) if version else '?'} installer={pkg.installer or 'none'} "
            f"{'system' if pkg.system else 'user'} {pkg.path}")
    for perm in SENSITIVE_PERMISSIONS:
        if perm in granted or perm in requested:
            rep.add("warn" if perm in granted else "info", "app_permission", pkg.name,
                    perm.rsplit(".", 1)[1] + (" granted" if perm in granted else " requested"))


def framework_files(adb: Adb, all_jars: bool = True) -> list[str]:
    files = []
    for d in FRAMEWORK_DIRS if all_jars else []:
        out = adb.shell(f"ls {d}/*.jar 2>/dev/null", timeout=20)
        files += [l.strip() for l in out.splitlines() if l.strip().endswith(".jar")]
    for f in FRAMEWORK_FILES:
        if adb.shell(f"[ -r {f} ] && echo y", timeout=10).strip() == "y":
            files.append(f)
    return files


def scan(emit=lambda ev: None, mode: str = "default", packages: list[str] | None = None) -> Report:
    if mode not in MODES:
        raise CheckError("bad_mode", mode)
    if mode == "app" and not packages:
        raise CheckError("no_package")
    t0 = time.time()
    rep = Report()
    rep.mode = mode
    rep.signatures = db_signatures()
    if rep.signatures == 0:
        raise CheckError("no_android_db")
    serial = pick_device()
    adb = Adb(serial)
    info = read_props(adb)
    rep.device = {"serial": serial, **info}
    emit({"ev": "device", "device": rep.device})

    pkgs = list_packages(adb)
    rep.device["packages_system"] = sum(1 for p in pkgs if p.system)
    rep.device["packages_user"] = sum(1 for p in pkgs if not p.system)

    if mode == "app":
        by_name = {p.name: p for p in pkgs}
        missing = [n for n in packages or [] if n not in by_name]
        if missing:
            raise CheckError("package_not_found", ",".join(missing))
        chosen = [by_name[n] for n in packages or []]
        names = {p.name for p in chosen}
        whole = Report()
        check_special_access(adb, pkgs, whole)
        rep.findings += [f for f in whole.findings if f.subject in names]
        for p in chosen:
            app_details(adb, p, rep)
        apps = chosen
        framework: list[str] = []
    else:
        check_build(info, rep)
        for p in pkgs:
            if not p.system and p.installer not in ("com.android.vending", "com.google.android.packageinstaller"):
                rep.add("info", "sideloaded", p.name, p.installer or "unknown")
        check_special_access(adb, pkgs, rep)
        unusual = check_unusual_system_apps(info, pkgs, rep)
        user_apps = [p for p in pkgs if not p.system]
        apps = {"quick": [], "user": user_apps, "default": user_apps + unusual, "deep": pkgs}[mode]
        framework = {"quick": [], "user": [], "default": framework_files(adb, all_jars=False),
                     "deep": framework_files(adb, all_jars=True)}[mode]
    emit({"ev": "checked", "packages": len(pkgs)})

    # 抜き出す対象:選んだアプリの APK(分割 APK も)と、Android の土台
    targets: list[tuple[str, str]] = []  # (端末の場所, どのアプリか)
    for p in apps:
        for path in apk_paths(adb, p):
            targets.append((path, p.name))
    for f in framework:
        targets.append((f, "framework"))
    if not targets:
        rep.seconds = round(time.time() - t0, 1)
        return rep

    work = os.path.join(WORK_ROOT, re.sub(r"[^\w.-]", "_", serial))
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    try:
        batch: list[tuple[str, str, str]] = []  # (手元の場所, 端末の場所, どのアプリか)
        batch_bytes = 0

        def flush() -> None:
            nonlocal batch, batch_bytes
            hits = clamscan([b[0] for b in batch])
            by_local = {b[0]: b for b in batch}
            for local, sig in hits:
                _, remote, owner = by_local.get(local, (local, local, ""))
                rep.add("danger", "malware", owner, f"{sig} {remote}")
                emit({"ev": "found", "package": owner, "signature": sig, "path": remote})
            for b in batch:
                try:
                    os.remove(b[0])
                except OSError:
                    pass
            batch, batch_bytes = [], 0

        for i, (remote, owner) in enumerate(targets):
            local = os.path.join(work, f"{i:05d}_" + os.path.basename(remote))
            if not adb.pull(remote, local):
                rep.skipped_files += 1
                continue
            size = os.path.getsize(local)
            rep.scanned_files += 1
            rep.scanned_bytes += size
            batch.append((local, remote, owner))
            batch_bytes += size
            emit({"ev": "progress", "done": i + 1, "total": len(targets), "bytes": rep.scanned_bytes})
            if batch_bytes >= BATCH_BYTES:
                flush()
        if batch:
            flush()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    rep.seconds = round(time.time() - t0, 1)
    return rep


# ---------------------------------------------------------------- output


LEVEL_JA = {"danger": "危険", "warn": "注意", "info": "確認"}
CODE_JA = {
    "malware": "ClamAV の Android 向けの定義に当たりました",
    "build_test_keys": "試験用の鍵で署名されたファームウェアです(安い端末に多く、改造を防げません)",
    "build_debug_type": "開発用のビルドです",
    "build_debuggable": "誰でも中を調べられる設定(ro.debuggable=1)のビルドです",
    "build_insecure": "保護が外れたビルドです(ro.secure=0)",
    "verified_boot": "起動時の検証が通っていません",
    "bootloader_unlocked": "ブートローダーのロックが外れています",
    "old_security_patch": "セキュリティパッチが 12 か月以上前です",
    "no_security_patch": "セキュリティパッチの日付がありません",
    "accessibility": "ユーザー補助(画面の読み取りと操作)が有効です",
    "notification_listener": "通知を読めるアプリです",
    "device_admin": "端末の管理アプリです",
    "install_unknown_apps": "ほかのアプリを入れる許可があります",
    "unusual_system_app": "メーカー名とも Google とも関係のない名前のシステムのアプリです",
    "sideloaded": "Play ストア以外から入ったアプリです",
    "app_info": "アプリの情報",
    "app_permission": "注意の要る権限",
}


def print_text(rep: Report) -> None:
    d = rep.device
    print(f"調べ方: {MODE_JA.get(rep.mode, rep.mode)}")
    print(f"{d.get('ro.product.manufacturer')} {d.get('ro.product.model')}  Android {d.get('ro.build.version.release')}"
          f"  パッチ {d.get('ro.build.version.security_patch')}")
    print(f"  {d.get('ro.build.fingerprint')}")
    print(f"  アプリ: システム {d.get('packages_system')} / 利用者 {d.get('packages_user')}")
    print(f"  調べたファイル {rep.scanned_files}({rep.scanned_bytes // (1024 * 1024)} MB)、"
          f"読めなかったファイル {rep.skipped_files}、定義 {rep.signatures} 件、{rep.seconds} 秒")
    order = {"danger": 0, "warn": 1, "info": 2}
    for f in sorted(rep.findings, key=lambda f: (order[f.level], f.code, f.subject)):
        print(f"[{LEVEL_JA[f.level]}] {CODE_JA.get(f.code, f.code)}: {f.subject} {f.detail}".rstrip())
    if rep.scanned_files == 0:
        print("ファイルは抜き出していません(ClamAV では調べていません)。")
    elif not any(f.level == "danger" for f in rep.findings):
        print("ClamAV の Android 向けの定義に当たったファイルはありません。")


def serve() -> None:
    """画面のアプリ用:1 行 1 つの JSON の命令を受け、出来事を 1 行ずつ返す。"""
    def emit(ev: dict) -> None:
        sys.stdout.write(json.dumps(ev, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    emit({"ev": "ready", "signatures": db_signatures()})
    for line in sys.stdin:
        try:
            cmd = json.loads(line).get("cmd")
        except ValueError:
            continue
        try:
            if cmd == "scan":
                req = json.loads(line)
                rep = scan(emit, req.get("mode", "default"), req.get("packages"))
                emit({"ev": "done", "report": asdict(rep)})
            elif cmd == "devices":
                emit({"ev": "devices", "devices": list_devices()})
            elif cmd == "build_db":
                emit({"ev": "db", "signatures": build_db()})
        except CheckError as e:
            emit({"ev": "error", "code": e.code, "detail": e.detail})


def main(argv: list[str]) -> int:
    if "--serve" in argv:
        serve()
        return 0
    cmd = argv[1] if len(argv) > 1 else "scan"
    try:
        if cmd == "build-db":
            print(f"Android 向けの定義 {build_db()} 件を {ANDROID_DB} に作りました")
            return 0
        if cmd == "scan":
            def emit(ev: dict) -> None:
                if ev["ev"] == "progress" and (ev["done"] % 50 == 0 or ev["done"] == ev["total"]):
                    print(f"  {ev['done']}/{ev['total']} ({ev['bytes'] // (1024 * 1024)} MB)", file=sys.stderr)
                elif ev["ev"] == "found":
                    print(f"  見つかりました: {ev['package']} {ev['signature']}", file=sys.stderr)
            mode = "default"
            if "--mode" in argv:
                mode = argv[argv.index("--mode") + 1]
            packages = [argv[i + 1] for i, a in enumerate(argv) if a == "--package" and i + 1 < len(argv)]
            rep = scan(emit, mode, packages)
            if "--json" in argv:
                print(json.dumps(asdict(rep), ensure_ascii=False, indent=1))
            else:
                print_text(rep)
            return 2 if any(f.level == "danger" for f in rep.findings) else 0
    except CheckError as e:
        print(f"失敗: {e.code} {e.detail}", file=sys.stderr)
        return 3
    print(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
