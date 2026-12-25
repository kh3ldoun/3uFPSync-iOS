#!/usr/bin/env python3
"""Validate public unsigned IPA structure. No signing credentials are read or printed."""
import argparse
import pathlib
import plistlib
import stat
import sys
import zipfile

def check(ipa):
    with zipfile.ZipFile(ipa) as z:
        names = z.namelist()
        if len(names) != len(set(names)) or z.testzip() is not None:
            raise ValueError("ZIP integrity check failed")
        for entry in z.infolist():
            p = pathlib.PurePosixPath(entry.filename)
            if p.is_absolute() or ".." in p.parts or "\\" in entry.filename or stat.S_ISLNK(entry.external_attr >> 16):
                raise ValueError("unsafe ZIP member")
            if "_CodeSignature" in p.parts or any(part.lower().endswith((".mobileprovision", ".provisionprofile", ".p12", ".pfx", ".key")) for part in p.parts):
                raise ValueError("public archive contains signing or provisioning material")
        apps = [n[:-len("/Info.plist")] for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2]
        if len(apps) != 1:
            raise ValueError("expected exactly one top-level app")
        host = apps[0]
        ids = []
        for suffix, point in (
            ("", None),
            ("/PlugIns/FPSyncTunnel.appex", "com.apple.networkextension.packet-tunnel"),
            ("/PlugIns/FPSyncWidgets.appex", "com.apple.widgetkit-extension"),
        ):
            path = host + suffix
            info = plistlib.loads(z.read(path + "/Info.plist"))
            bid = info["CFBundleIdentifier"]
            exe = info["CFBundleExecutable"]
            if not isinstance(bid, str) or not bid:
                raise ValueError("missing bundle identifier")
            if not isinstance(exe, str) or exe in ("", ".", "..") or "/" in exe or "\\" in exe or path + "/" + exe not in names:
                raise ValueError("missing or invalid bundle executable")
            if point and info.get("NSExtension", {}).get("NSExtensionPointIdentifier") != point:
                raise ValueError("incorrect extension point")
            ids.append(bid)
        if len(set(ids)) != 3 or any(not bid.startswith(ids[0] + ".") for bid in ids[1:]):
            raise ValueError("extension identifiers must be distinct children of host ID")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipa", type=pathlib.Path)
    args = parser.parse_args()
    try:
        check(args.ipa)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, plistlib.InvalidFileException) as error:
        print("FAIL:", error, file=sys.stderr)
        return 1
    print("PASS: ZIP structure, host, tunnel, widgets, distinct bundle IDs; no embedded signing resource bundles or provisioning files")
    print("NOTE: this does not verify Mach-O signatures or on-device operation")
    return 0

if __name__ == "__main__":
    sys.exit(main())
