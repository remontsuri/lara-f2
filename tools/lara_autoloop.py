#!/usr/bin/env python3
"""lara-autoloop: automation around lara-f2's profile-driven workflow for kc27.

Implements the pattern extracted from Ping-2o/lara-f2 + Ping-2o/ios-offsets-db:
  * fetch signed per-machine/build profile with ETag cache + fallback host
  * verify Ed25519 signature over canonical JSON and reject unsigned/tampered data
  * validate required profile invariants (fail-closed, never overwrite valid cache)
  * compare against our local Terminus profile and template hashes
  * emit C header/JSON usable by our local builds
  * print upstream/fork/activity status using local clones and optional gh API

Usage:
  python D:/kc27/tools/lara_autoloop.py sync
  python D:/kc27/tools/lara_autoloop.py compare
  python D:/kc27/tools/lara_autoloop.py emit
  python D:/kc27/tools/lara_autoloop.py status
  python D:/kc27/tools/lara_autoloop.py all
  python D:/kc27/tools/lara_autoloop.py selftest
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

REPO = Path(__file__).resolve().parents[1]
OUT_DIR = REPO / "out" / "lara_autoloop"
PROFILE_BASES = [
    "https://lara-f2-profiles.pages.dev/v1/profile",
    "https://lara-f2.pages.dev/v1/profile",
]
PUBKEY_RAW = bytes([
    0x1b, 0x8f, 0x2c, 0xc3, 0xa0, 0xcb, 0x59, 0x26,
    0x6f, 0xd9, 0x0c, 0x27, 0x9c, 0x05, 0x4e, 0x6a,
    0x23, 0x6b, 0x19, 0xf8, 0xab, 0x40, 0xc3, 0x6c,
    0x2e, 0x5f, 0xd1, 0x32, 0x1c, 0xd4, 0x76, 0xf5,
])
PUBKEY_FPR = "343b81c8997b11a1"
# SubjectPublicKeyInfo prefix for raw Ed25519 public key (RFC 8410).
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")

EXPECTED_MACHINE = "iPhone14,7"
EXPECTED_BUILD = "24A446"
TEMPLATE_MAX_ANCESTORS = 3


def log(msg: str) -> None:
    print(msg, flush=True)


def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_ed25519(msg: bytes, sig: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(PUBKEY_RAW).verify(sig, msg)
            return True
        except Exception:
            return False
    except Exception:
        pass
    # Fallback: system openssl with DER SPKI key.
    with tempfile.TemporaryDirectory(prefix="lara_verify_") as td:
        pub = Path(td) / "pub.der"
        m = Path(td) / "msg.bin"
        s = Path(td) / "sig.bin"
        pub.write_bytes(SPKI_ED25519_PREFIX + PUBKEY_RAW)
        m.write_bytes(msg)
        s.write_bytes(sig)
        p = subprocess.run([
            "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
            "-inkey", str(pub), "-rawin", "-in", str(m), "-sigfile", str(s),
        ], capture_output=True)
        return p.returncode == 0


def verify_envelope(env: dict) -> tuple[bool, str, dict | None]:
    if not isinstance(env, dict):
        return False, "envelope-not-object", None
    for key in ("machine", "build", "sha256", "signature_ed25519", "profile"):
        if key not in env:
            return False, f"missing-envelope-key:{key}", None
    if env.get("schema") != 1:
        return False, f"unexpected-schema:{env.get('schema')}", None
    prof = env["profile"]
    if not isinstance(prof, dict):
        return False, "profile-not-object", None
    if prof.get("machine") != env.get("machine") or prof.get("build") != env.get("build"):
        return False, "identity-mismatch", None
    canon = canonical_bytes(prof)
    actual_sha = sha256_hex(canon)
    if actual_sha != env.get("sha256"):
        return False, "sha256-mismatch", None
    if str(env.get("signature_encoding", "hex")).lower() != "hex":
        return False, f"unsupported-signature-encoding:{env.get('signature_encoding')}", None
    try:
        sig = bytes.fromhex(env["signature_ed25519"])
    except Exception:
        return False, "signature-not-hex", None
    if len(sig) != 64:
        return False, f"bad-signature-length:{len(sig)}", None
    if not verify_ed25519(canon, sig):
        return False, "ed25519-signature-invalid", None
    return True, "ok", prof


def _int_hex(v) -> int | None:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 0)
        except ValueError:
            return None
    return None


def validate_profile(profile: dict, machine: str, build: str) -> list[str]:
    errors: list[str] = []
    if profile.get("machine") != machine:
        errors.append(f"profile.machine={profile.get('machine')!r} != {machine!r}")
    if profile.get("build") != build:
        errors.append(f"profile.build={profile.get('build')!r} != {build!r}")
    comp = profile.get("completeness") or {}
    if comp:
        if comp.get("covered") != comp.get("total"):
            errors.append(f"incomplete profile {comp.get('covered')}/{comp.get('total')}")
    if profile.get("missing"):
        errors.append(f"profile has missing fields: {profile.get('missing')}")
    va = profile.get("va_layout") or {}
    bits = va.get("bits")
    if bits not in (39, 42):
        errors.append(f"va_layout.bits invalid: {bits!r}")
    if machine == EXPECTED_MACHINE and bits != 39:
        errors.append(f"iPhone14,7 must be 39-bit VA, got {bits!r}")
    if isinstance(bits, int):
        if va.get("va_mask") != (1 << bits) - 1:
            errors.append("va_layout.va_mask mismatch")
        if va.get("sign_extend_mask") != (~((1 << bits) - 1)) & ((1 << 64) - 1):
            errors.append("va_layout.sign_extend_mask mismatch")
    ex = profile.get("extra_db_offsets") or {}
    req_ex = [
        "allproc", "kernproc", "proc_task_alloc", "proc_p_fd_ofiles",
        "host_stats_umull_site", "host_stats_variant", "scratch_base", "scratch_size",
        "image_size", "hwx_cpusubtype", "read_sink_low_plane", "read_sink_high_plane",
        "read_template", "read_template_sha256", "write_template", "write_template_sha256",
        "exact_write_template", "exact_write_template_sha256", "zero_template",
        "zero_template_sha256", "socket_pid_hash_descriptor", "socket_debug",
    ]
    for k in req_ex:
        if k not in ex or ex[k] in (None, ""):
            errors.append(f"extra_db_offsets missing {k}")
    lo = profile.get("lara_offsets") or {}
    req_l = [
        "off_proc_p_name", "off_proc_p_pid", "off_proc_p_proc_ro", "off_proc_ro_pr_task",
        "off_task_itk_space", "off_thread_t_tro", "off_thread_ast", "off_thread_ctid",
        "off_thread_ro_tro_proc", "off_thread_ro_tro_task", "off_ucred_cr_label",
        "off_vnode_v_flag", "off_vnode_v_parent", "off_vnode_v_name",
    ]
    for k in req_l:
        if k not in lo or lo[k] in (None, ""):
            errors.append(f"lara_offsets missing {k}")
    rc = profile.get("remote_call") or {}
    for k in ("proc_task_alloc", "task_itk_space", "task_map", "thread_ast", "thread_ctid",
              "thread_machine_kstackptr", "thread_ro_tro_task", "thread_machine_upcb"):
        if k not in rc or rc[k] in (None, ""):
            errors.append(f"remote_call missing {k}")
    tp = profile.get("terminus_port") or {}
    kl = tp.get("kernel_layout") or {}
    if tp:
        if tp.get("layout_supported") is not True:
            errors.append("terminus_port.layout_supported is not true")
        if tp.get("plan_supported") is not True:
            errors.append("terminus_port.plan_supported is not true")
        if kl.get("layout_supported") is not True or kl.get("socket_compatible") is not True:
            errors.append("terminus_port.kernel_layout not supported/compatible")
        if tp.get("unsupported_reasons"):
            errors.append(f"terminus_port.unsupported_reasons={tp.get('unsupported_reasons')}")
    tpl = profile.get("templates") or {}
    if not tpl.get("catalog_sha256"):
        errors.append("templates.catalog_sha256 missing")
    if not profile.get("slide_leak"):
        errors.append("slide_leak missing")
    return errors


def fetch_url(url: str, etag: str | None, timeout: float) -> tuple[int, bytes | None, str | None, str]:
    req = urllib.request.Request(url, headers={
        "User-Agent": "lara-autoloop/1.0 (kc27)",
        "Cache-Control": "no-cache",
    })
    if etag:
        req.add_header("If-None-Match", etag)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), resp.headers.get("ETag"), ""
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, None, e.headers.get("ETag"), ""
        return e.code, None, e.headers.get("ETag"), f"http-{e.code}"
    except Exception as e:
        return 0, None, None, f"{type(e).__name__}:{e}"


def paths_for(out_dir: Path, machine: str, build: str):
    ident = f"{machine}-{build}".replace(",", "_")
    return {
        "cache": out_dir / f"{ident}.signed.json",
        "etag": out_dir / f"{ident}.etag",
        "meta": out_dir / f"{ident}.meta.json",
        "verified": out_dir / f"{ident}.verified.json",
        "status": out_dir / "status.json",
    }


def load_verified(out_dir: Path, machine: str, build: str) -> dict:
    p = paths_for(out_dir, machine, build)
    if not p["cache"].is_file():
        raise SystemExit(f"[FAIL] no cached profile at {p['cache']}; run sync first")
    env = json.loads(p["cache"].read_text(encoding="utf-8"))
    ok, msg, prof = verify_envelope(env)
    if not ok:
        raise SystemExit(f"[FAIL] cached profile verification failed: {msg}")
    errs = validate_profile(prof, machine, build)
    if errs:
        raise SystemExit("[FAIL] cached profile invariants failed: " + "; ".join(errs))
    return env


def cmd_sync(args) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    machine, build = args.machine, args.build
    p = paths_for(out_dir, machine, build)
    etag = p["etag"].read_text(encoding="utf-8").strip() if p["etag"].is_file() and p["cache"].is_file() else None
    last_err = ""
    for base in PROFILE_BASES:
        url = f"{base}/{machine}/{build}.json"
        status, body, new_etag, err = fetch_url(url, etag, args.timeout)
        if status == 304 and p["cache"].is_file():
            env = json.loads(p["cache"].read_text(encoding="utf-8"))
            ok, msg, prof = verify_envelope(env)
            if not ok:
                last_err = f"{url}: cached profile invalid after 304: {msg}"
                continue
            errs = validate_profile(prof, machine, build)
            if errs:
                last_err = f"{url}: cached profile invariants failed: {errs}"
                continue
            log(f"[OK] 304 Not Modified: {url} (cached profile re-verified)")
            return _sync_finish(p, env, prof, url, "304", time.time(), args)
        if status != 200 or body is None:
            last_err = f"{url}: status={status} {err}"
            log(f"[WARN] {last_err}")
            continue
        try:
            env = json.loads(body.decode("utf-8"))
        except Exception as e:
            last_err = f"{url}: invalid JSON: {e}"
            log(f"[WARN] {last_err}")
            continue
        ok, msg, prof = verify_envelope(env)
        if not ok:
            last_err = f"{url}: fail-closed, rejecting profile: {msg}"
            log(f"[FAIL] {last_err}")
            continue
        errs = validate_profile(prof, machine, build)
        if errs:
            last_err = f"{url}: fail-closed, invariant errors: {errs}"
            log(f"[FAIL] {last_err}")
            continue
        p["cache"].write_bytes(body)
        if new_etag:
            p["etag"].write_text(new_etag, encoding="utf-8")
        elif p["etag"].is_file():
            p["etag"].unlink()
        log(f"[OK] fetched {url} status=200 sha256={env.get('sha256')} sig=ed25519:{PUBKEY_FPR}")
        return _sync_finish(p, env, prof, url, "200", time.time(), args)
    log(f"[FAIL] all profile hosts failed: {last_err}")
    return 1


def _sync_finish(p, env, prof, url, fetch_status, now, args) -> int:
    comp = prof.get("completeness") or {}
    meta = {
        "fetched_at": int(now),
        "fetched_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "source": url,
        "fetch_status": fetch_status,
        "machine": env.get("machine"),
        "build": env.get("build"),
        "kernel_uuid": env.get("kernel_uuid"),
        "sha256": env.get("sha256"),
        "signature_verified": True,
        "pubkey_fpr": PUBKEY_FPR,
        "completeness": comp,
        "va_bits": (prof.get("va_layout") or {}).get("bits"),
        "profile_generated_at": prof.get("generated_at"),
        "massage": "ok",
    }
    p["meta"].write_text(json.dumps(meta, indent=1, ensure_ascii=False), encoding="utf-8")
    p["verified"].write_text(json.dumps(env, indent=1, ensure_ascii=False), encoding="utf-8")
    p["status"].write_text(json.dumps(meta, indent=1, ensure_ascii=False), encoding="utf-8")
    log(f"[OK] verified profile saved: {p['verified']}")
    log(f"     profile completeness={comp.get('covered')}/{comp.get('total')} va_bits={meta['va_bits']} kernel_uuid={meta['kernel_uuid']}")
    log(f"     generated_at={meta['profile_generated_at']} sha256={meta['sha256']}")
    return 0


def find_local_templates(search_roots: list[Path], expected: dict[str, str], descendants: int = TEMPLATE_MAX_ANCESTORS) -> dict:
    result = {"found": {}, "missing": {}, "candidates": {}}
    hashes: dict[str, list[str]] = {}
    for root in search_roots:
        if not root.exists():
            continue
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in (".git", "build", "DerivedData", "node_modules")]
            for fn in files:
                if not fn.endswith(".hwx"):
                    continue
                fp = Path(base) / fn
                try:
                    h = sha256_hex(fp.read_bytes())
                except Exception:
                    continue
                hashes.setdefault(h, []).append(str(fp))
    for name, h in expected.items():
        if not h:
            continue
        found = hashes.get(h.lower(), [])
        if found:
            result["found"][f"{name}:{h}"] = found
        else:
            result["missing"][f"{name}:{h}"] = None
    for h, paths in hashes.items():
        result["candidates"][h] = paths
    return result


def cmd_compare(args) -> int:
    out_dir = Path(args.out_dir)
    env = load_verified(out_dir, args.machine, args.build)
    prof = env["profile"]
    ex = prof["extra_db_offsets"]
    kl = prof.get("terminus_port", {}).get("kernel_layout", {})
    tprof = None
    tpath = Path(args.terminus_profile)
    if tpath.is_file():
        tprof = json.loads(tpath.read_text(encoding="utf-8"))
    comparisons = []
    mismatches = []

    def add(name, expected, actual):
        exp_i, act_i = _int_hex(expected), _int_hex(actual)
        if exp_i is not None and act_i is not None:
            ok = exp_i == act_i
            exp_s, act_s = hex(exp_i), hex(act_i)
        else:
            ok = expected == actual
            exp_s, act_s = str(expected), str(actual)
        comparisons.append({"field": name, "signed": exp_s, "local": act_s, "ok": ok})
        if not ok:
            mismatches.append(f"{name}: signed={exp_s} local={act_s}")

    if tprof is not None:
        addr = tprof.get("addresses", {})
        ev = tprof.get("evidence", {})
        add("kernel_sha256", prof.get("kernel_sha256"), tprof.get("kernel_sha256"))
        add("static_kernel_base", kl.get("static_kernel_base", ex.get("static_kernel_base", 0)), addr.get("static_kernel_base"))
        add("image_size", kl.get("image_size", ex.get("image_size")), addr.get("image_size"))
        add("host_vm_info64_control_base", kl.get("host_vm_info64_control_base", ex.get("host_vm_info64_control_base")), addr.get("host_vm_info64_control_base"))
        add("host_vm_info64_data_base", kl.get("host_vm_info64_data_base", ex.get("host_vm_info64_data_base")), addr.get("host_vm_info64_data_base"))
        add("host_vm_info64_size", kl.get("host_vm_info64_size", ex.get("host_vm_info64_size")), addr.get("host_vm_info64_size"))
        for k in ("bulk_read_control_base", "bulk_read_data_base", "bulk_read_ack_control_base",
                  "bulk_read_ack_data_base", "scratch_base", "scratch_size", "static_kernel_base"):
            if k in kl:
                add(k, kl.get(k), addr.get(k))
        for k in ("hwx_cpusubtype", "hwx_cpu_subtype"):
            if k in ex:
                add(k, ex.get(k), ev.get("hwx_cpu_subtype"))
                break
        read_planes = ev.get("read_sink_planes")
        if isinstance(read_planes, list) and len(read_planes) == 2:
            add("read_sink_low_plane", ex.get("read_sink_low_plane"), read_planes[0])
            add("read_sink_high_plane", ex.get("read_sink_high_plane"), read_planes[1])
        write_planes = ev.get("write_sink_planes")
        if isinstance(write_planes, list) and len(write_planes) == 2:
            add("write_low_plane", kl.get("write_low_plane", ex.get("write_low_plane", 93)), write_planes[0])
            add("write_high_plane", kl.get("write_high_plane", ex.get("write_high_plane", 94)), write_planes[1])
        # Key remote-call/offset fields vs our local Terminus profile if present.
        # (Our Terminus profile may not carry them; then note as info only.)
        if tprof.get("remote_call"):
            for k, v in tprof["remote_call"].items():
                if k in prof.get("remote_call", {}):
                    add(f"remote_call.{k}", prof["remote_call"][k], v)
    else:
        log(f"[WARN] local Terminus profile not found: {tpath}")

    # Template hash check against local repos.
    expected_tpl = {
        "read_template": ex.get("read_template_sha256"),
        "write_template": ex.get("write_template_sha256"),
        "exact_write_template": ex.get("exact_write_template_sha256"),
        "zero_template": ex.get("zero_template_sha256"),
    }
    roots = [Path(r) for r in args.template_root]
    tpl_info = find_local_templates(roots, expected_tpl)
    tpl_names = {
        "read_template": ex.get("read_template"),
        "write_template": ex.get("write_template"),
        "exact_write_template": ex.get("exact_write_template"),
        "zero_template": ex.get("zero_template"),
    }
    missing_tpl = [k for k in expected_tpl if f"{k}:{expected_tpl[k]}" in tpl_info["missing"]]
    report = {
        "machine": args.machine,
        "build": args.build,
        "profile_sha256": env.get("sha256"),
        "kernel_uuid": env.get("kernel_uuid"),
        "terminus_profile": str(tpath) if tprof is not None else None,
        "comparisons": comparisons,
        "mismatches": mismatches,
        "template_expected": {"names": tpl_names, "sha256": expected_tpl},
        "template_found": tpl_info["found"],
        "template_missing": tpl_info["missing"],
        "template_candidates": tpl_info["candidates"],
        "template_missing_names": missing_tpl,
        "summary": {
            "comparisons": len(comparisons),
            "mismatches": len(mismatches),
            "template_found": len(tpl_info["found"]),
            "template_missing": len(missing_tpl),
        },
    }
    out_path = out_dir / "compare.json"
    out_path.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    for c in comparisons:
        log(("[ OK ] " if c["ok"] else "[DIFF] ") + f"{c['field']}: signed={c['signed']} local={c['local']}")
    if tprof is None:
        log("[WARN] no local Terminus profile provided; address comparison skipped")
    for k, v in tpl_info["found"].items():
        log(f"[ OK ] template {k} -> {Path(v[0]).name}")
    for k in missing_tpl:
        log(f"[WARN] template hash not found locally: {k} (expected name {tpl_names.get(k)})")
    log(f"[RESULT] comparisons={len(comparisons)} mismatches={len(mismatches)} template_found={len(tpl_info['found'])} template_missing={len(missing_tpl)} report={out_path}")
    return 1 if mismatches else 0


def cmd_emit(args) -> int:
    out_dir = Path(args.out_dir)
    env = load_verified(out_dir, args.machine, args.build)
    prof = env["profile"]
    lo = prof.get("lara_offsets") or {}
    rc = prof.get("remote_call") or {}
    ex = prof.get("extra_db_offsets") or {}
    kl = prof.get("terminus_port", {}).get("kernel_layout", {})
    lines = [
        "/* AUTO-GENERATED by tools/lara_autoloop.py from signed lara profile.",
        f" * machine={args.machine} build={args.build} profile_sha256={env.get('sha256')}",
        " * Do not edit by hand; rerun: python tools/lara_autoloop.py all",
        " */",
        "#ifndef LARA_AUTOLOOP_PROFILE_H",
        "#define LARA_AUTOLOOP_PROFILE_H",
        "",
        f"#define LARA_PROFILE_MACHINE \"{args.machine}\"",
        f"#define LARA_PROFILE_BUILD \"{args.build}\"",
        f"#define LARA_PROFILE_VA_BITS {int((prof.get('va_layout') or {}).get('bits', 0))}",
        f"#define LARA_PROFILE_PROC_TASK_ALLOC 0x{int(rc.get('proc_task_alloc', ex.get('proc_task_alloc', 0))):x}",
        f"#define LARA_PROFILE_PROC_P_NAME 0x{int(lo.get('off_proc_p_name', 0)):x}",
        f"#define LARA_PROFILE_PROC_P_PID 0x{int(lo.get('off_proc_p_pid', 0)):x}",
        f"#define LARA_PROFILE_PROC_P_PROC_RO 0x{int(lo.get('off_proc_p_proc_ro', 0)):x}",
        f"#define LARA_PROFILE_PROC_RO_PR_TASK 0x{int(lo.get('off_proc_ro_pr_task', 0)):x}",
        f"#define LARA_PROFILE_TASK_ITK_SPACE 0x{int(lo.get('off_task_itk_space', 0)):x}",
        f"#define LARA_PROFILE_THREAD_T_TRO 0x{int(lo.get('off_thread_t_tro', 0)):x}",
        f"#define LARA_PROFILE_THREAD_AST 0x{int(lo.get('off_thread_ast', 0)):x}",
        f"#define LARA_PROFILE_THREAD_CTID 0x{int(lo.get('off_thread_ctid', 0)):x}",
        f"#define LARA_PROFILE_THREAD_RO_TRO_PROC 0x{int(lo.get('off_thread_ro_tro_proc', 0)):x}",
        f"#define LARA_PROFILE_THREAD_RO_TRO_TASK 0x{int(lo.get('off_thread_ro_tro_task', 0)):x}",
        f"#define LARA_PROFILE_UCRED_CR_LABEL 0x{int(lo.get('off_ucred_cr_label', 0)):x}",
        "",
        "/* Terminus / ANE F2 geometry from signed profile. */",
    ]
    for key, macro in [
        ("static_kernel_base", "LARA_PROFILE_STATIC_KERNEL_BASE"),
        ("image_size", "LARA_PROFILE_IMAGE_SIZE"),
        ("host_vm_info64_control_base", "LARA_PROFILE_HOST_VM_INFO64_CTRL"),
        ("host_vm_info64_data_base", "LARA_PROFILE_HOST_VM_INFO64_DATA"),
        ("host_vm_info64_size", "LARA_PROFILE_HOST_VM_INFO64_SIZE"),
        ("bulk_read_control_base", "LARA_PROFILE_BULK_READ_CTRL"),
        ("bulk_read_data_base", "LARA_PROFILE_BULK_READ_DATA"),
        ("bulk_read_ack_control_base", "LARA_PROFILE_BULK_ACK_CTRL"),
        ("bulk_read_ack_data_base", "LARA_PROFILE_BULK_ACK_DATA"),
        ("scratch_base", "LARA_PROFILE_SCRATCH_BASE"),
        ("scratch_size", "LARA_PROFILE_SCRATCH_SIZE"),
        ("read_sink_low_plane", "LARA_PROFILE_READ_SINK_LOW"),
        ("read_sink_high_plane", "LARA_PROFILE_READ_SINK_HIGH"),
        ("write_low_plane", "LARA_PROFILE_WRITE_LOW"),
        ("write_high_plane", "LARA_PROFILE_WRITE_HIGH"),
        ("socket_pid_hash_descriptor", "LARA_PROFILE_SOCKET_PID_HASH"),
    ]:
        src = kl if key in kl else ex
        v = src.get(key, ex.get(key))
        if isinstance(v, int):
            lines.append(f"#define {macro} 0x{v:x}ULL")
    lines.append("")
    lines.append("/* Signed template hashes expected by lara-f2. */")
    for k, macro in [
        ("read_template_sha256", "LARA_PROFILE_TPL_READ_SHA256"),
        ("write_template_sha256", "LARA_PROFILE_TPL_WRITE_SHA256"),
        ("exact_write_template_sha256", "LARA_PROFILE_TPL_EXACT_WRITE_SHA256"),
        ("zero_template_sha256", "LARA_PROFILE_TPL_ZERO_SHA256"),
    ]:
        if ex.get(k):
            lines.append(f"#define {macro} \"{ex[k]}\"")
    lines += ["", "#endif /* LARA_AUTOLOOP_PROFILE_H */", ""]
    hpath = out_dir / "lara_profile_generated.h"
    hpath.write_text("\n".join(lines), encoding="utf-8")
    jpath = out_dir / "lara_profile_offsets.json"
    jpath.write_text(json.dumps({
        "machine": args.machine, "build": args.build,
        "profile_sha256": env.get("sha256"),
        "va_layout": prof.get("va_layout"),
        "lara_offsets_hex": prof.get("lara_offsets_hex", {}),
        "remote_call": rc,
        "extra_db_offsets": {k: ex.get(k) for k in sorted(ex.keys())},
        "terminus_kernel_layout": kl,
    }, indent=1, ensure_ascii=False), encoding="utf-8")
    log(f"[OK] emitted {hpath}")
    log(f"[OK] emitted {jpath}")
    return 0


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 20) -> str:
    try:
        p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or p.stderr).strip()
    except Exception as e:
        return f"ERR:{type(e).__name__}:{e}"


def cmd_status(args) -> int:
    out_dir = Path(args.out_dir)
    info = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "repos": {}, "remote": {}}
    for name, path in [("lara-f2", Path("D:/temp/opencode/lara-f2")),
                       ("ios-offsets-db", Path("D:/temp/opencode/ios-offsets-db"))]:
        if not path.exists():
            continue
        head = _run(["git", "rev-parse", "--short", "HEAD"], path)
        last = _run(["git", "log", "-1", "--pretty=%ad %s", "--date=short"], path)
        cnt = _run(["git", "rev-list", "--count", "--since=2026-12-26", "HEAD"], path)
        tags = _run(["git", "tag"], path)
        info["repos"][name] = {
            "path": str(path), "head": head, "last": last,
            "commits_since_2026_12_26": cnt, "tag_count": len(tags.splitlines()) if tags else 0,
        }
        log(f"[REPO] {name}: head={head} commits_since_2026_12_26={cnt} tags={info['repos'][name]['tag_count']}")
        log(f"       last: {last}")
    if shutil.which("gh"):
        for repo in ("Ping-2o/lara-f2", "Ping-2o/ios-offsets-db"):
            out = _run(["gh", "api", f"repos/{repo}", "--jq",
                        "[.stargazers_count,.forks_count,.open_issues_count,.pushed_at]|@tsv"], timeout=15)
            if out and not out.startswith("ERR:"):
                info["remote"][repo] = out
                log(f"[GH] {repo}: stars/forks/open_issues/pushed={out}")
                rel = _run(["gh", "api", f"repos/{repo}/releases?per_page=1", "--jq",
                            '.[0]|[.tag_name,.published_at]|@tsv'], timeout=15)
                if rel and not rel.startswith("ERR:"):
                    info["remote"][repo + ":latest_release"] = rel
                    log(f"[GH] {repo} latest_release: {rel}")
    synced = paths_for(out_dir, args.machine, args.build)["meta"]
    if synced.is_file():
        meta = json.loads(synced.read_text(encoding="utf-8"))
        info["cached_profile"] = meta
        log(f"[CACHE] {args.machine}/{args.build} fetched_at={meta.get('fetched_iso')} sha256={meta.get('sha256')} complete={meta.get('completeness')}")
    else:
        log(f"[CACHE] no synced profile for {args.machine}/{args.build}")
    (out_dir / "status_report.json").write_text(json.dumps(info, indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


def cmd_selftest(args) -> int:
    out_dir = Path(args.out_dir)
    failures = []
    load_verified(out_dir, args.machine, args.build)
    env = json.loads(paths_for(out_dir, args.machine, args.build)["cache"].read_text(encoding="utf-8"))
    ok, msg, prof = verify_envelope(env)
    if not ok:
        failures.append(f"real profile should verify: {msg}")
    # tamper test
    env2 = json.loads(json.dumps(env))
    env2["profile"]["extra_db_offsets"]["proc_task_alloc"] = 0x123456
    ok2, msg2, _ = verify_envelope(env2)
    if ok2:
        failures.append("tampered profile must fail verification")
    # canonicalization / sha check
    if sha256_hex(canonical_bytes(prof)) != env.get("sha256"):
        failures.append("canonical sha mismatch")
    # invariant test: remove a required field must fail validation
    prof3 = json.loads(json.dumps(prof))
    prof3["extra_db_offsets"].pop("read_template_sha256", None)
    errs3 = validate_profile(prof3, args.machine, args.build)
    if not any("read_template_sha256" in e for e in errs3):
        failures.append("missing template hash not detected")
    # negative test: wrong VA bits for iPhone14,7
    prof4 = json.loads(json.dumps(prof))
    prof4.setdefault("va_layout", {})["bits"] = 42
    errs4 = validate_profile(prof4, args.machine, args.build)
    if not any("must be 39-bit VA" in e for e in errs4):
        failures.append("wrong VA-bits invariant not detected")
    # sample emit shape check
    for key in ("lara_offsets", "remote_call", "terminus_port", "extra_db_offsets"):
        if key not in prof:
            failures.append(f"profile missing block {key}")
    if failures:
        for f in failures:
            log(f"[FAIL] selftest: {f}")
        return 1
    log("[PASS] selftest: signature ok, tamper rejected, invariants enforced")
    return 0


def profile_snapshot(env: dict) -> dict:
    prof = env.get("profile") or {}
    ex = prof.get("extra_db_offsets") or {}
    lo = prof.get("lara_offsets") or {}
    rc = prof.get("remote_call") or {}
    kl = (prof.get("terminus_port") or {}).get("kernel_layout") or {}
    return {
        "profile_sha256": env.get("sha256"),
        "machine": env.get("machine"),
        "build": env.get("build"),
        "kernel_uuid": env.get("kernel_uuid"),
        "profile_generated_at": prof.get("generated_at"),
        "completeness": prof.get("completeness"),
        "va_bits": (prof.get("va_layout") or {}).get("bits"),
        "fields": {
            "proc_task_alloc": rc.get("proc_task_alloc", ex.get("proc_task_alloc")),
            "off_proc_p_name": lo.get("off_proc_p_name"),
            "off_proc_p_pid": lo.get("off_proc_p_pid"),
            "off_proc_p_proc_ro": lo.get("off_proc_p_proc_ro"),
            "off_proc_ro_pr_task": lo.get("off_proc_ro_pr_task"),
            "off_task_itk_space": lo.get("off_task_itk_space"),
            "off_thread_t_tro": lo.get("off_thread_t_tro"),
            "off_thread_ast": lo.get("off_thread_ast"),
            "off_thread_ctid": lo.get("off_thread_ctid"),
            "off_thread_ro_tro_task": lo.get("off_thread_ro_tro_task"),
            "static_kernel_base": kl.get("static_kernel_base", ex.get("static_kernel_base")),
            "image_size": kl.get("image_size", ex.get("image_size")),
            "host_vm_info64_control_base": kl.get("host_vm_info64_control_base", ex.get("host_vm_info64_control_base")),
            "host_vm_info64_data_base": kl.get("host_vm_info64_data_base", ex.get("host_vm_info64_data_base")),
            "bulk_read_control_base": kl.get("bulk_read_control_base", ex.get("bulk_read_control_base")),
            "bulk_read_data_base": kl.get("bulk_read_data_base", ex.get("bulk_read_data_base")),
            "scratch_base": kl.get("scratch_base", ex.get("scratch_base")),
            "read_sink_low_plane": ex.get("read_sink_low_plane"),
            "read_sink_high_plane": ex.get("read_sink_high_plane"),
            "write_low_plane": kl.get("write_low_plane", ex.get("write_low_plane")),
            "write_high_plane": kl.get("write_high_plane", ex.get("write_high_plane")),
            "read_template_sha256": ex.get("read_template_sha256"),
            "write_template_sha256": ex.get("write_template_sha256"),
            "exact_write_template_sha256": ex.get("exact_write_template_sha256"),
            "zero_template_sha256": ex.get("zero_template_sha256"),
            "slide_leak_preferred": (prof.get("slide_leak") or {}).get("preferred"),
        },
    }


def cmd_drift(args) -> int:
    out_dir = Path(args.out_dir)
    env = load_verified(out_dir, args.machine, args.build)
    snap = profile_snapshot(env)
    bpath = out_dir / "baseline.json"
    dpath = out_dir / "drift.json"
    previous = None
    if bpath.is_file():
        try:
            previous = json.loads(bpath.read_text(encoding="utf-8"))
        except Exception:
            previous = None
    changed = []
    if previous is None:
        bpath.write_text(json.dumps(snap, indent=1, ensure_ascii=False), encoding="utf-8")
        status = "baseline-created"
    else:
        if previous.get("profile_sha256") != snap.get("profile_sha256"):
            changed.append("profile_sha256")
        if previous.get("profile_generated_at") != snap.get("profile_generated_at"):
            changed.append("profile_generated_at")
        pf, cf = previous.get("fields") or {}, snap.get("fields") or {}
        for k in sorted(set(pf) | set(cf)):
            if pf.get(k) != cf.get(k):
                changed.append(f"fields.{k}")
        status = "changed" if changed else "unchanged"
    report = {
        "status": status,
        "changed": changed,
        "previous_sha256": (previous or {}).get("profile_sha256"),
        "current_sha256": snap.get("profile_sha256"),
        "current": snap,
    }
    dpath.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    if status == "baseline-created":
        log(f"[DRIFT] baseline created sha256={snap.get('profile_sha256')} -> {bpath}")
    elif status == "unchanged":
        log(f"[DRIFT] no changes vs baseline sha256={snap.get('profile_sha256')}")
    else:
        log(f"[DRIFT] changes={len(changed)} vs baseline: {', '.join(changed)}")
    if args.update_baseline and status != "unchanged":
        bpath.write_text(json.dumps(snap, indent=1, ensure_ascii=False), encoding="utf-8")
        log(f"[DRIFT] baseline updated -> {bpath}")
    return 0


TWEAKLOADER_RESOURCES = {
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


def _find_default_app_ipa() -> Path | None:
    for ipa_dir in (REPO / "out" / "lara_autoloop" / "lara-build", REPO / "out" / "ipa"):
        if not ipa_dir.exists():
            continue
        pats = ["lara*.ipa", "Cyanide-beta3-h14-patched-*_signed.ipa", "Cyanide*signed.ipa", "Terminus*signed.ipa"]
        for pat in pats:
            cands = sorted(ipa_dir.glob(pat), key=lambda p: p.stat().st_mtime, reverse=True)
            if cands:
                return cands[0]
    return None


def cmd_app_check(args) -> int:
    import zipfile
    out_dir = Path(args.out_dir)
    env = load_verified(out_dir, args.machine, args.build)
    prof = env.get("profile") or {}
    ex = prof.get("extra_db_offsets") or {}
    app = Path(args.app_ipa) if args.app_ipa else _find_default_app_ipa()
    result = {
        "app_ipa": str(app) if app else None,
        "exists": bool(app and app.is_file()),
        "zip_ok": False,
        "ipa_sha256": None,
        "hwx": {},
        "terminus_family": {"expected": {}, "found": {}, "missing": []},
        "lara_defaults": {"expected": {}, "found": {}, "missing": []},
        "bundled_resources": {"expected": {}, "found": {}, "missing": [], "mismatch": []},
        "verdict": "FAIL",
    }
    if not app or not app.is_file():
        result["reason"] = "app-ipa-not-found"
        log("[FAIL] app-check: IPA not found")
        (out_dir / "app_check.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
        return 1
    result["ipa_sha256"] = sha256_hex(app.read_bytes())
    try:
        with zipfile.ZipFile(app) as z:
            bad = z.testzip()
            result["zip_ok"] = bad is None
            result["zip_bad_entry"] = bad
            names = z.namelist()
            names_set = set(names)
            result["has_info_plist"] = any(n.endswith("/Info.plist") for n in names)
            marker = getattr(args, "feature_marker", None)
            marker_hits = []
            for n in names:
                if n.endswith("/"):
                    continue
                if n.lower().endswith(".hwx"):
                    data = z.read(n)
                    result["hwx"][sha256_hex(data)] = {"name": Path(n).name, "size": len(data), "path": n}
                elif marker:
                    try:
                        blob = z.read(n)
                    except Exception:
                        continue
                    if marker.encode("utf-8") in blob:
                        marker_hits.append(n)
            if marker:
                result["feature_marker"] = marker
                result["feature_found_in"] = marker_hits[:20]
            # TweakLoader / license resources that xcross does not copy by itself.
            for fname, rel in TWEAKLOADER_RESOURCES.items():
                src = REPO / rel
                src_hash = sha256_hex(src.read_bytes()) if src.is_file() else None
                if src_hash:
                    result["bundled_resources"]["expected"][fname] = src_hash
                ipa_name = None
                for n in names:
                    if n.endswith("/lara.app/" + fname):
                        ipa_name = n
                        break
                if ipa_name is None:
                    result["bundled_resources"]["missing"].append(fname)
                    continue
                data = z.read(ipa_name)
                h = sha256_hex(data)
                if src_hash and h != src_hash:
                    result["bundled_resources"]["mismatch"].append(fname)
                    continue
                result["bundled_resources"]["found"][fname] = ipa_name
    except Exception as e:
        result["zip_error"] = f"{type(e).__name__}:{e}"
    # Local Terminus resource family (what our Cyanide/Terminus app actually ships).
    tdirs = [REPO / "lara" / "kexploit" / "terminus_templates", REPO / "research" / "Terminus" / "resources"]
    for nm in ("read_template.hwx", "write_max_template.hwx", "write_exact6_template.hwx", "zero_h18_template.hwx"):
        fp = next((d / nm for d in tdirs if (d / nm).is_file()), None)
        if fp is not None:
            result["terminus_family"]["expected"][nm] = sha256_hex(fp.read_bytes())
    for nm, h in result["terminus_family"]["expected"].items():
        if h in result["hwx"]:
            result["terminus_family"]["found"][nm] = result["hwx"][h]["name"]
        else:
            result["terminus_family"]["missing"].append(nm)
    # lara signed-profile defaults (our app may legitimately use a different Terminus family).
    for key in ("read_template_sha256", "write_template_sha256", "exact_write_template_sha256", "zero_template_sha256"):
        h = ex.get(key)
        if h:
            result["lara_defaults"]["expected"][key] = h
    for key, h in result["lara_defaults"]["expected"].items():
        if h in result["hwx"]:
            result["lara_defaults"]["found"][key] = result["hwx"][h]["name"]
        else:
            result["lara_defaults"]["missing"].append(key)
    marker_ok = True
    if getattr(args, "feature_marker", None):
        marker_ok = bool(result.get("feature_found_in"))
        if not marker_ok:
            result["feature_marker_error"] = "marker-not-found-in-ipa"
    resources_ok = not result["bundled_resources"]["missing"] and not result["bundled_resources"]["mismatch"]
    ok = bool(result["zip_ok"] and result.get("has_info_plist") and not result["terminus_family"]["missing"] and marker_ok and resources_ok)
    result["verdict"] = "PASS" if ok else "FAIL"
    (out_dir / "app_check.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    log(f"[{'PASS' if ok else 'FAIL'}] app-check: ipa={app.name} sha256={result['ipa_sha256'][:16]} zip_ok={result['zip_ok']}")
    if getattr(args, "feature_marker", None):
        log(f"       feature_marker={result.get('feature_marker')!r} found_in={result.get('feature_found_in')}")
    log(f"       terminus_family={len(result['terminus_family']['found'])}/{len(result['terminus_family']['expected'])} missing={result['terminus_family']['missing']}")
    log(f"       lara_defaults={len(result['lara_defaults']['found'])}/{len(result['lara_defaults']['expected'])} missing={result['lara_defaults']['missing']} (informational; Terminus family may differ)")
    br = result["bundled_resources"]
    log(f"       bundled_resources={len(br['found'])}/{len(br['expected'])} missing={br['missing']} mismatch={br['mismatch']}")
    return 0 if ok else 1


def cmd_verify_log(args) -> int:
    out_dir = Path(args.out_dir)
    log_path = Path(getattr(args, "device_log", None) or "")
    result = {
        "device_log": str(log_path),
        "exists": log_path.is_file(),
        "checks": {},
        "verdict": "FAIL",
    }
    if not log_path.is_file():
        result["reason"] = "device-log-not-found"
        (out_dir / "device_log_check.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
        log(f"[FAIL] device-log: file not found: {log_path}")
        return 1
    env = load_verified(out_dir, args.machine, args.build)
    prof = env.get("profile") or {}
    text = log_path.read_text(encoding="utf-8", errors="replace")
    lines = [l for l in text.splitlines() if l.startswith("[profile] ")]
    result["profile_lines"] = lines[-5:]
    if not lines:
        result["reason"] = "no-[profile]-line-in-log"
        (out_dir / "device_log_check.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
        log(f"[FAIL] device-log: no '[profile] ' line in {log_path}")
        return 1
    line = lines[-1]
    comp = prof.get("completeness") or {}
    expected = {
        "machine": args.machine,
        "build": args.build,
        "ed25519": "verified",
        "sha256": env.get("sha256"),
        "completeness": f"{comp.get('covered')}/{comp.get('total')}",
        "va_bits": str((prof.get("va_layout") or {}).get("bits")),
        "key": PUBKEY_FPR,
    }
    checks = {k: bool(v) and (f"{k}={v}" in line) for k, v in expected.items()}
    result["expected"] = expected
    result["checks"] = checks
    result["profile_line"] = line
    ok = all(checks.values())
    result["verdict"] = "PASS" if ok else "FAIL"
    (out_dir / "device_log_check.json").write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding="utf-8")
    log(f"[{'PASS' if ok else 'FAIL'}] device-log: {log_path} checks={sum(checks.values())}/{len(checks)}")
    if not ok:
        log(f"       last [profile] line: {line[:500]}")
    return 0 if ok else 1


def cmd_gate(args) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    checks = []

    def record(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        log(f"[{'PASS' if ok else 'FAIL'}] gate:{name} {detail}")
        return bool(ok)

    # Skill presence / contract check.
    skill_paths = [
        Path("C:/Users/vladc/.config/opencode/skills/lara-autoloop/SKILL.md"),
        Path("D:/.hermes/skills/research/lara-autoloop/SKILL.md"),
    ]
    skill_ok = True
    skill_detail = []
    for sp in skill_paths:
        if not sp.is_file():
            skill_ok = False
            skill_detail.append(f"missing:{sp}")
            continue
        txt = sp.read_text(encoding="utf-8", errors="replace")
        if "name: lara-autoloop" not in txt or "lara_autoloop.py" not in txt or "gate" not in txt:
            skill_ok = False
            skill_detail.append(f"bad-contract:{sp}")
    record("skill", skill_ok, ";".join(skill_detail) or f"{len(skill_paths)} files")

    record("sync", cmd_sync(args) == 0, "")
    record("compare", cmd_compare(args) == 0, "")
    record("emit", cmd_emit(args) == 0, "")

    # Emitted header content + compile check.
    env = load_verified(out_dir, args.machine, args.build)
    prof = env["profile"]
    ex = prof.get("extra_db_offsets") or {}
    lo = prof.get("lara_offsets") or {}
    rc = prof.get("remote_call") or {}
    hpath = out_dir / "lara_profile_generated.h"
    header_ok = hpath.is_file()
    header_detail = ""
    if header_ok:
        h = hpath.read_text(encoding="utf-8")
        expected_lines = {
            "LARA_PROFILE_VA_BITS": str((prof.get("va_layout") or {}).get("bits")),
            "LARA_PROFILE_PROC_TASK_ALLOC": f"0x{int(rc.get('proc_task_alloc', ex.get('proc_task_alloc', 0))):x}",
            "LARA_PROFILE_PROC_P_NAME": f"0x{int(lo.get('off_proc_p_name', 0)):x}",
            "LARA_PROFILE_TASK_ITK_SPACE": f"0x{int(lo.get('off_task_itk_space', 0)):x}",
            "LARA_PROFILE_THREAD_CTID": f"0x{int(lo.get('off_thread_ctid', 0)):x}",
            "LARA_PROFILE_TPL_READ_SHA256": f'"{ex.get("read_template_sha256")}"',
        }
        missing = [f"{k} -> {v}" for k, v in expected_lines.items() if f"#define {k} {v}" not in h]
        header_ok = not missing
        header_detail = ";".join(missing)
    record("emit_header_values", header_ok, header_detail)
    clang = shutil.which("clang") or ("D:/.tools/llvm19/bin/clang.exe" if Path("D:/.tools/llvm19/bin/clang.exe").is_file() else None)
    compile_ok = False
    compile_detail = ""
    if clang and hpath.is_file():
        with tempfile.TemporaryDirectory(prefix="lara_gate_") as td:
            cfile = Path(td) / "check.c"
            cfile.write_text('#include "lara_profile_generated.h"\nint main(void){return (int)(LARA_PROFILE_PROC_TASK_ALLOC + LARA_PROFILE_PROC_P_NAME);}\n', encoding="utf-8")
            p = subprocess.run([clang, "-fsyntax-only", "-I", str(out_dir), str(cfile)], capture_output=True, text=True)
            compile_ok = p.returncode == 0
            compile_detail = (p.stderr or p.stdout).strip()[:300]
    else:
        compile_detail = "clang-not-found"
    record("emit_header_compile", compile_ok, compile_detail)

    record("drift", cmd_drift(args) == 0, "")
    record("selftest", cmd_selftest(args) == 0, "")
    record("app_check", cmd_app_check(args) == 0, "")
    if getattr(args, "device_log", None):
        record("device_profile_log", cmd_verify_log(args) == 0, "")
    passed = all(c["ok"] for c in checks)
    report = {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "machine": args.machine,
        "build": args.build,
        "profile_sha256": env.get("sha256"),
        "passed": passed,
        "checks": checks,
    }
    (out_dir / "gate_report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    n_ok = sum(1 for c in checks if c["ok"])
    log(f"[GATE {'PASS' if passed else 'FAIL'}] {n_ok}/{len(checks)} checks -> {out_dir / 'gate_report.json'}")
    return 0 if passed else 1


def cmd_all(args) -> int:
    rc = cmd_sync(args)
    if rc:
        return rc
    rc = cmd_compare(args)
    if rc:
        return rc
    rc = cmd_emit(args)
    if rc:
        return rc
    return cmd_selftest(args)


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--out-dir", default=str(OUT_DIR))
    common.add_argument("--machine", default=EXPECTED_MACHINE)
    common.add_argument("--build", default=EXPECTED_BUILD)
    common.add_argument("--timeout", type=float, default=25.0)
    common.add_argument("--terminus-profile", default=str(REPO / "research" / "Terminus" / "device_profiles" / "iphone14,7-24a446.json"))
    common.add_argument("--template-root", action="append", default=[
        str(REPO / "lara" / "kexploit" / "terminus_templates"),
        str(REPO / "research" / "Terminus" / "resources"),
        str(REPO / "research" / "Cyanide-beta3-h14" / "Cyanide" / "terminus" / "resources"),
        str(REPO / "research" / "Fluidity-14-7" / "resources"),
    ])
    common.add_argument("--app-ipa", default=None, help="IPA to verify in app-check/gate")
    common.add_argument("--feature-marker", default=None, help="UTF-8 marker that must exist inside the IPA (feature presence check)")
    common.add_argument("--device-log", default=None, help="device lara.log for post-install profile diagnostics verification")
    common.add_argument("--update-baseline", action="store_true", help="update drift baseline after successful drift check")
    ap = argparse.ArgumentParser(description="lara-autoloop: signed-profile automation adapted to kc27")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("sync", "compare", "emit", "status", "all", "selftest", "drift", "app-check", "verify-log", "gate"):
        sub.add_parser(name, parents=[common])
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    handlers = {
        "sync": cmd_sync, "compare": cmd_compare, "emit": cmd_emit,
        "status": cmd_status, "all": cmd_all, "selftest": cmd_selftest,
        "drift": cmd_drift, "app-check": cmd_app_check, "verify-log": cmd_verify_log, "gate": cmd_gate,
    }
    return handlers[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
