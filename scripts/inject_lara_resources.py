#!/usr/bin/env python3
"""Inject TweakLoader and license resources into an xcross-built lara IPA.

xcross does not reproduce Xcode's PBXFileSystemSynchronizedBuildFileExceptionSet
membership: TweakLoader's SPM resources and lara/licenses are omitted from the
IPA, so Tweak Loader cannot load Catalog.json/Ink.json and the UI loses its
preview assets. This script copies them into Payload/lara.app/ deterministically.

Usage:
    python scripts/inject_lara_resources.py <lara.ipa> [--repo-root DIR] [--list]

Exit status: 0 when every required resource is present with the source hash,
non-zero otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import sys
import zipfile
from pathlib import Path

RESOURCES = {
    "Catalog.json": "TweakLoader/Sources/TweakCore/Resources/Catalog.json",
    "Classic.plist": "TweakLoader/Sources/TweakCore/Resources/Classic.plist",
    "Ink.json": "TweakLoader/Sources/TweakCore/Resources/Ink.json",
    "solarium_dark.jpg": "TweakLoader/Sources/TweakUI/Resources/solarium_dark.jpg",
    "solarium_light.jpg": "TweakLoader/Sources/TweakUI/Resources/solarium_light.jpg",
    "LICENSE_ChOma.md": "lara/licenses/LICENSE_ChOma.md",
    "LICENSE_RootHideManagerApp.md": "lara/licenses/LICENSE_RootHideManagerApp.md",
    "LICENSE_XPF.md": "lara/licenses/LICENSE_XPF.md",
    "LICENSE_libgrabkernel2.md": "lara/licenses/LICENSE_libgrabkernel2.md",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_app_root(names: list[str]) -> str:
    for n in names:
        if n.endswith("/Info.plist"):
            return n[: -len("Info.plist")]
    for n in names:
        if "/lara.app/" in n:
            return n.split("/lara.app/")[0] + "/lara.app/"
    raise SystemExit("could not locate lara.app/ inside IPA")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)

    repo = Path(args.repo_root)
    ipa = Path(args.ipa)
    if not ipa.is_file():
        print(f"[inject] FAIL: IPA not found: {ipa}")
        return 2

    sources: dict[str, bytes] = {}
    for name, rel in RESOURCES.items():
        src = repo / rel
        if not src.is_file():
            print(f"[inject] FAIL: missing source {src}")
            return 2
        sources[name] = src.read_bytes()
        if args.list:
            print(f"[inject] {name} <- {rel} bytes={len(sources[name])} sha256={sha256(sources[name])}")
    if args.list:
        return 0

    tmp = ipa.with_name(ipa.name + ".inject.tmp")
    if tmp.exists():
        tmp.unlink()
    added = 0
    replaced = 0
    same = 0
    with zipfile.ZipFile(ipa, "r") as zin:
        names = zin.namelist()
        app_root = find_app_root(names)
        targets = {app_root + name: name for name in sources}
        with zipfile.ZipFile(tmp, "w") as zout:
            for info in zin.infolist():
                if info.filename in targets:
                    continue
                zout.writestr(info, zin.read(info.filename))
            for arcname, name in targets.items():
                data = sources[name]
                old = None
                if arcname in names:
                    old = zin.read(arcname)
                zi = zipfile.ZipInfo(arcname)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                zout.writestr(zi, data)
                if old is None:
                    added += 1
                elif old == data:
                    same += 1
                else:
                    replaced += 1
                print(f"[inject] {arcname} bytes={len(data)} sha256={sha256(data)}")
        # Validate the temporary archive before replacing the original.
        with zipfile.ZipFile(tmp, "r") as zchk:
            bad = zchk.testzip()
            if bad is not None:
                tmp.unlink()
                print(f"[inject] FAIL: zip test failed at {bad}")
                return 3
    os.replace(tmp, ipa)
    print(f"[inject] OK ipa={ipa} added={added} replaced={replaced} same={same}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
