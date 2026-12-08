import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import droid_check as dc  # noqa: E402


class FakeAdb(dc.Adb):
    def __init__(self, replies):
        super().__init__("X")
        self.replies = replies

    def shell(self, command, timeout=60, check=False):
        for key, val in self.replies.items():
            if command.startswith(key):
                return val
        return ""


class ParseTest(unittest.TestCase):
    def test_list_packages_reads_paths_and_installer(self):
        adb = FakeAdb({
            "pm list packages -f -i -s": "package:/system/app/Foo/Foo.apk=com.foo  installer=null\n"
                                          "package:/system/priv-app/Bar/Bar.apk=com.bar.x  installer=null\n",
            "pm list packages -f -i -3": "package:/data/app/~~a==/com.ev-1/base.apk=com.ev  installer=com.android.vending\n",
        })
        pkgs = dc.list_packages(adb)
        self.assertEqual([(p.name, p.system, p.installer) for p in pkgs],
                         [("com.bar.x", True, ""), ("com.foo", True, ""), ("com.ev", False, "com.android.vending")])
        self.assertEqual(pkgs[2].path, "/data/app/~~a==/com.ev-1/base.apk")

    def test_build_checks(self):
        rep = dc.Report()
        dc.check_build({"ro.build.tags": "test-keys", "ro.build.type": "userdebug", "ro.debuggable": "1",
                        "ro.secure": "1", "ro.boot.verifiedbootstate": "orange",
                        "ro.build.version.security_patch": "2020-01-05"}, rep)
        codes = {f.code for f in rep.findings}
        self.assertEqual(codes, {"build_test_keys", "build_debug_type", "build_debuggable", "verified_boot",
                                 "old_security_patch"})
        rep = dc.Report()
        dc.check_build({"ro.build.tags": "release-keys", "ro.build.type": "user", "ro.debuggable": "0",
                        "ro.secure": "1", "ro.boot.verifiedbootstate": "green",
                        "ro.build.version.security_patch": time_patch()}, rep)
        self.assertEqual(rep.findings, [])

    def test_unusual_system_apps_skip_brand_and_common(self):
        rep = dc.Report()
        pkgs = [dc.Package("com.google.android.gms", "/p", True), dc.Package("com.acme.camera", "/p", True),
                dc.Package("com.xyz.update", "/system/app/U/U.apk", True), dc.Package("com.other", "/p", False)]
        dc.check_unusual_system_apps({"ro.product.manufacturer": "ACME", "ro.product.brand": "acme"}, pkgs, rep)
        self.assertEqual([f.subject for f in rep.findings], ["com.xyz.update"])

    def test_special_access(self):
        adb = FakeAdb({
            "settings get secure enabled_accessibility_services": "com.evil/.Svc:com.sys/.A\n",
            "settings get secure enabled_notification_listeners": "null\n",
            "dumpsys device_policy": "  Admin: ComponentInfo{com.mdm/com.mdm.Admin}\n",
            "cmd appops query-op": "com.sys\ncom.browser\n",
        })
        rep = dc.Report()
        dc.check_special_access(adb, [dc.Package("com.sys", "/p", True)], rep)
        got = sorted((f.code, f.subject, f.level) for f in rep.findings)
        self.assertEqual(got, [("accessibility", "com.evil", "warn"), ("accessibility", "com.sys", "warn"),
                               ("device_admin", "com.mdm", "warn"),
                               ("install_unknown_apps", "com.browser", "info"),
                               ("install_unknown_apps", "com.sys", "warn")])


class AppDetailsTest(unittest.TestCase):
    def test_granted_and_requested_permissions(self):
        adb = FakeAdb({"dumpsys package com.x": (
            "    versionName=1.2.3\n    requested permissions:\n      android.permission.READ_SMS\n"
            "      android.permission.CAMERA\n    runtime permissions:\n"
            "      android.permission.CAMERA: granted=true, flags=[ ]\n")})
        rep = dc.Report()
        dc.app_details(adb, dc.Package("com.x", "/data/app/x/base.apk", False, "com.android.vending"), rep)
        got = [(f.code, f.level, f.detail.split(" ")[0]) for f in rep.findings]
        self.assertEqual(got, [("app_info", "info", "version=1.2.3"), ("app_permission", "info", "READ_SMS"),
                               ("app_permission", "warn", "CAMERA")])


def time_patch():
    import time
    t = time.gmtime()
    return f"{t.tm_year}-{t.tm_mon:02d}-01"


if __name__ == "__main__":
    unittest.main()
