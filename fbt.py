#!/usr/bin/env python3
"""FlipIAM 1.0.0 project-local build, launch and cleanup commands."""
import argparse
import time
import tempfile
import hashlib
import csv
import io
import zipfile
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tools.evidence import source_digest
from tools.host_build import ensure_ufbt, find_ufbt, prepare_runner, sdk_home, HostSetupError
from tools.memory_report import stream_relocations, seal, embed_runtime, sdk_exports, validate_package, build_metrics, enforce_budgets, positive_bytes, symbol_hash, private_exports, hash_table

ROOT = Path(__file__).resolve().parent
# SDK officiel 1.5.1 (sha256 dfde39df…2e2ffe) + découpe runtimes FlipIAM
EXPECTED_SDK = (88, 2)
EXPECTED_FIRMWARE = "1.5.1"
LOCAL_SDK = "flipper-sdk-1.5.1"
BUNDLED_SDK = Path("tools/sdk/flipiam-f7-sdk-1.5.1.zip")
BUNDLED_SDK_SHA256 = "65fadcf2d453c8b93ce74de9a9c6dbe2cd218955675f4db81cdb4d90e3d40b08"
# Chemins réservés/générés seulement ; jamais supprimer envs ou SDK user
OUTPUTS = ("dist", "build", ".build", ".ufbt", ".sconsign.dblite", ".sconsign.tmp", "flipiam.fap", "flipiam.elf", "flipiam.fap.elf")


def remove(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)
    else:
        return
    print(f"Removed {path.relative_to(ROOT)}")


def clean():
    for name in OUTPUTS:
        remove(ROOT / name)
    # Nettoyage cache limité aux dirs source/tool du projet
    remove(ROOT / "__pycache__")
    for folder in (ROOT / "src", ROOT / "tools"):
        if folder.is_symlink() or not folder.is_dir():
            continue
        for current, dirs, _ in os.walk(folder, followlinks=False):
            if "__pycache__" in dirs:
                remove(Path(current) / "__pycache__")
                dirs.remove("__pycache__")
    print("FlipIAM: local build outputs cleaned.")
    return 0


def sdk_selection(override=None):
    """Resolve the exact installed uFBT state, using its own SDK manifest."""
    home = Path(override).expanduser().absolute() if override else ROOT / ".ufbt" / LOCAL_SDK
    if home.name == "current" and (home/"components.json").is_file():
        home = home.parent
    home = home.resolve()
    current = home/"current"
    components_doc = json.loads((current/"components.json").read_text())
    components = components_doc["components"]
    meta = components_doc["meta"]
    if meta["hw_target"] != "f7":
        raise ValueError("SDK is not for Flipper Zero f7")
    def component(name):
        result = (current/components[name]).resolve()
        if not result.is_relative_to(current.resolve()):
            raise ValueError("SDK component escapes current: " + name)
        return result
    headers = component("sdk_headers.dir")
    opts = json.loads((headers/"sdk.opts").read_text())
    if str(opts["hardware"]) != "7":
        raise ValueError("sdk.opts hardware target is not f7")
    symbols = Path(opts["sdk_symbols"].replace(opts["sdk_path_subst"], headers.as_posix())).resolve()
    if not symbols.is_relative_to(headers) or not symbols.is_file():
        raise ValueError("SDK API symbol table missing or outside SDK headers")
    runner = component("scripts.dir")/"runfap.py"
    if not runner.is_file():
        raise ValueError("SDK runfap.py missing")
    return home, symbols, runner, meta


def matching_sdk(home):
    try:
        _, symbols, _, meta = sdk_selection(str(home))
        version, _ = sdk_exports(symbols)
        return version == EXPECTED_SDK and meta.get("version") == EXPECTED_FIRMWARE
    except (OSError, ValueError, KeyError, TypeError):
        return False


def check_sdk_archive(archive):
    """Check the local release identity before allowing uFBT to install it."""
    with zipfile.ZipFile(archive) as package:
        names = package.namelist()
        from pathlib import PurePosixPath
        if len(names) != len(set(names)) or any(PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts or "\\" in name for name in names):
            raise ValueError("Unsafe or duplicate SDK archive path")
        if names.count("components.json") != 1:
            raise ValueError("SDK components.json missing or ambiguous")
        manifest = json.loads(package.read("components.json"))
        meta, components = manifest["meta"], manifest["components"]
        if meta.get("hw_target") != "f7" or meta.get("version") != EXPECTED_FIRMWARE:
            raise ValueError(f"SDK archive must target firmware {EXPECTED_FIRMWARE} / f7")
        header = components["sdk_headers.dir"]
        if PurePosixPath(header).is_absolute() or ".." in PurePosixPath(header).parts:
            raise ValueError("Invalid SDK headers path")
        # CSV API parfois plus profond ds l'arbre headers SDK
        candidates = [n for n in package.namelist() if n.startswith(header+"/") and n.endswith("/api_symbols.csv")]
        if len(candidates) != 1:
            raise ValueError("SDK archive API table missing or ambiguous")
        rows = list(csv.DictReader(io.StringIO(package.read(candidates[0]).decode("utf-8"))))
        if [r["name"] for r in rows if r["entry"] == "Version" and r["status"] == "+"] != ["%d.%d" % EXPECTED_SDK]:
            raise ValueError("SDK archive ABI must be %d.%d" % EXPECTED_SDK)
        if not any(r["entry"] == "Function" and r["status"] == "+" for r in rows):
            raise ValueError("SDK archive export table is empty")
        if package.testzip():
            raise ValueError("SDK archive failed CRC verification")


def bundled_sdk():
    archive = ROOT / BUNDLED_SDK
    if archive.is_symlink() or not archive.is_file():
        raise ValueError(f'Bundled SDK missing: {archive}; extract the complete FlipIAM archive')
    if hashlib.sha256(archive.read_bytes()).hexdigest() != BUNDLED_SDK_SHA256:
        raise ValueError('Bundled SDK SHA-256 mismatch; extract the original FlipIAM archive')
    check_sdk_archive(archive)
    return archive


def installed_bundle_matches(local, archive):
    # Vérif le SDK installé, pas juste version ou marqueur cache
    current = local / 'current'
    if not (current/'ufbt_state.json').is_file() or not matching_sdk(local):
        return False
    try:
        with zipfile.ZipFile(archive) as z:
            for entry in z.infolist():
                if entry.is_dir():
                    continue
                p = current / entry.filename
                if not p.is_file() or not p.resolve().is_relative_to(current.resolve()):
                    return False
                if p.stat().st_size != entry.file_size or p.read_bytes() != z.read(entry):
                    return False
        return True
    except (OSError, ValueError, zipfile.BadZipFile):
        return False


def choose_sdk(args):
    """Use the immutable project-bundled SDK by default, never a global SDK."""
    local = ROOT / '.ufbt' / LOCAL_SDK
    def local_target():
        if local.is_symlink() or local.parent.is_symlink() or (local/'current').is_symlink():
            raise ValueError('Refusing a symlinked local SDK directory')
        return local

    if args.sdk_root:
        return sdk_home(args.sdk_root, for_install=bool(args.sdk_archive)), args.sdk_archive
    if args.sdk_archive:
        return local_target(), args.sdk_archive
    archive = bundled_sdk()
    target = local_target()
    if installed_bundle_matches(target, archive):
        return target, None
    if args.no_install:
        raise ValueError('Bundled SDK not installed; automatic provisioning is disabled')
    print(f'Using bundled SDK: {archive}', flush=True)
    return target, archive


WEAVE_HEADERS = frozenset('weave weave_ble weave_keystore weave_nfc weave_permissions weave_platform weave_security weave_usb'.split())


def weave_contract(root):
    """Verify the vendored API snapshot and the compiled resolver constants."""
    base = root / 'src/backends/weave'
    manifest = (base / 'SOURCE').read_text()
    hashes = {}
    for line in manifest.splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  include/weave/([a-z_]+)\.h', line)
        if match:
            digest, name = match.groups()
            if name in hashes:
                raise ValueError('duplicate Weave header provenance: ' + name)
            path = base / 'include/weave' / (name + '.h')
            if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError('Weave header provenance mismatch: ' + name)
            hashes[name] = digest
    if hashes.keys() != WEAVE_HEADERS:
        raise ValueError('incomplete Weave header provenance')
    source = (base / 'symbols.h').read_text()
    names = re.findall(r'X\((weave_[a-zA-Z0-9_]+)\)', source)
    constants = re.findall(r'^#define FI_HASH_(weave_[a-zA-Z0-9_]+) 0x([0-9a-fA-F]+)u$', source, re.M)
    if len(set(names)) != len(names) or len(dict(constants)) != len(constants) or set(names) != dict(constants).keys():
        raise ValueError('Weave resolver symbol/hash list mismatch')
    for name, value in constants:
        if symbol_hash(name) != int(value, 16):
            raise ValueError('incorrect Weave resolver hash: ' + name)
    hash_table(names)
    return hashes, set(names)


def strict_sdk(root, version, exports, meta):
    hashes, required = weave_contract(root)
    if version != EXPECTED_SDK or meta.get('version') != EXPECTED_FIRMWARE:
        raise ValueError('validation requires the bundled SDK %s / ABI %d.%d' % (EXPECTED_FIRMWARE, *EXPECTED_SDK))
    # API Weave absente du SDK officiel, résolue par hash à l'exec
    if required & exports:
        raise ValueError('Weave symbols must not be SDK imports: ' + ', '.join(sorted(required & exports)))
    private = private_exports(root / 'src/modules.c')
    if private & exports:
        raise ValueError('private resolver shadows SDK exports')
    hash_table(private | exports | required)
    return hashes, required


def sdk_fingerprint(home, symbols, runner):
    """Fingerprint the selected SDK metadata, API CSV and launch script."""
    current = home / 'current'
    components = json.loads((current / 'components.json').read_text())['components']
    opts = current / components['sdk_headers.dir'] / 'sdk.opts'
    return {label: hashlib.sha256(path.read_bytes()).hexdigest() for label, path in
            [('components.json', current / 'components.json'), ('sdk.opts', opts),
             ('api_symbols.csv', symbols), ('runfap.py', runner)]}


def doctor(args):
    """Read-only checks; this is not a compiler invocation or package proof."""
    ok = True
    try:
        hashes, required = weave_contract(ROOT)
        print(f'Bundled Weave contract: {len(hashes)} headers, {len(required)} resolver symbols verified')
    except (OSError, ValueError) as exc:
        print(f'Bundled Weave contract: FAIL: {exc}', file=sys.stderr)
        ok = False
    try:
        ufbt = find_ufbt(ROOT)
    except HostSetupError as exc:
        print(str(exc), file=sys.stderr)
        ufbt = None
    print('uFBT:', ufbt or 'NOT FOUND (build can install it locally)')
    print('GNU ARM on PATH:', shutil.which('arm-none-eabi-gcc') or 'NOT FOUND (uFBT may provision its own toolchain)')
    try:
        home, archive = choose_sdk(args)
        if archive is not None:
            print(f'SDK archive verified: {archive}; run build to install locally')
            return 0 if ok and ufbt else 1
        home, symbols, runner, meta = sdk_selection(str(home))
        version, exports = sdk_exports(symbols)
        strict_sdk(ROOT, version, exports, meta)
        print(f'SDK: {home}; Weave {meta["version"]}; ABI {version[0]}.{version[1]}; {len(exports)} exports')
        print('SDK metadata/API hashes:', json.dumps(sdk_fingerprint(home, symbols, runner), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'SDK preflight: FAIL: {exc}', file=sys.stderr)
        ok = False
    print('No firmware binary compiled by doctor.')
    return 0 if ok and ufbt else 1


def write_artifact(path, data):
    temporary = path.with_name("." + path.name + ".tmp")
    if temporary.is_symlink():
        temporary.unlink()
    temporary.write_bytes(data)
    temporary.replace(path)


def device_memory(python, port, fap=None, *, threads=False):
    command = [python, str(ROOT / "tools/device_memory.py"), "--port", port]
    if fap is not None:
        command += ["--fap", str(fap)]
    if threads:
        command.append("--threads")
    env = dict(os.environ)
    env.pop("PYTHONHOME", None)
    env.pop("PYTHONPATH", None)
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                            errors="replace", timeout=60, check=False, env=env)
    if result.returncode:
        raise ValueError(result.stderr.strip() or "Device memory probe failed")
    report = json.loads(result.stdout)
    print("Device heap (CLI):", flush=True)
    print(report["free_output"].strip())
    print(report["free_blocks_output"].strip())
    if "parse_error" in report:
        print(report["parse_error"], file=sys.stderr)
    else:
        print(f"Heap free={report['free_bytes']} bytes; largest={report['largest_block_bytes']} bytes; blocks={report['block_count']}")
    if "assessment" in report:
        print("Memory budget:", json.dumps(report["assessment"], sort_keys=True))
    if "firmware" in report:
        print("Device firmware:", json.dumps(report["firmware"], sort_keys=True))
    if "threads_output" in report:
        print("Thread memory (top 0):\n" + report["threads_output"])
    return report


def flipiam_active(report):
    return bool(re.search(r'^\s*flipiam(?:_(?:fido|card)_runtime)?\s+', report.get('threads_output', ''), re.M | re.I))


def compare_idle_snapshots(before, after):
    """Compare two observed idle samples; never claim a proven leak."""
    for report in (before, after):
        if flipiam_active(report):
            raise ValueError("idle comparison requires FlipIAM to be closed")
        if not report.get("firmware_match") or "parse_error" in report:
            raise ValueError("both snapshots require valid matching firmware and heap data")
        for field in ("free_bytes", "largest_block_bytes"):
            if type(report.get(field)) is not int or report[field] < 0:
                raise ValueError("invalid heap snapshot")
        if report["largest_block_bytes"] > report["free_bytes"]:
            raise ValueError("inconsistent heap snapshot")
    if before.get("port") != after.get("port") or before.get("firmware") != after.get("firmware"):
        raise ValueError("snapshot port or firmware changed")
    if not before.get("source_sha256") or before.get("source_sha256") != after.get("source_sha256"):
        raise ValueError("project source changed between snapshots")
    def uptime(report):
        match = re.search(r"Uptime: (\d+)h(\d+)m(\d+)s", report.get("threads_output", ""))
        if not match:
            raise ValueError("missing uptime in thread snapshot")
        h, m, s = map(int, match.groups())
        return h*3600+m*60+s
    elapsed = uptime(after)-uptime(before)
    if elapsed <= 0:
        raise ValueError("uptime did not advance; take both measurements during the same boot")
    return {"free_change_bytes": after["free_bytes"]-before["free_bytes"],
            "largest_block_change_bytes": after["largest_block_bytes"]-before["largest_block_bytes"],
            "elapsed_uptime_seconds": elapsed,
            "same_fap_sha256": bool(before.get("fap_sha256")) and before.get("fap_sha256") == after.get("fap_sha256"),
            "limitations": "Manual idle observations; same device and boot must be confirmed by the operator. Delta alone does not prove a leak."}


def diagnose(args):
    try:
        home, archive = choose_sdk(args)
        if archive is not None:
            raise ValueError('Run python fbt.py build once to install the bundled SDK')
        home, _, runner, _ = sdk_selection(str(home))
        env = dict(os.environ, UFBT_HOME=str(home))
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)
        python = prepare_runner(ROOT, runner, env, args.no_install)
        fap = ROOT / "build/flipiam.fap"
        report = device_memory(python, args.port, fap if fap.is_file() else None, threads=True)
        if not fap.is_file():
            print("No local built FAP; device memory was measured without a build.")
        report["source_sha256"] = source_digest(ROOT)
        report["fap_sha256"] = hashlib.sha256(fap.read_bytes()).hexdigest() if fap.is_file() else None
        output = ROOT / "build"
        if output.is_symlink():
            raise ValueError("refusing diagnostic output directory symlink")
        output.mkdir(exist_ok=True)
        snapshot = getattr(args, "snapshot", None)
        if snapshot in ("before", "after") and flipiam_active(report):
            print("FlipIAM is still running: saving a during snapshot instead of an idle snapshot.")
            snapshot = "during"
        name = f"device-memory-{snapshot}.json" if snapshot else "device-memory-diagnose.json"
        write_artifact(output / name, (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())
        print(f"Saved diagnostic: build/{name}")
        if snapshot == "after" and (output / "device-memory-before.json").is_file():
            before = json.loads((output / "device-memory-before.json").read_text())
            comparison = compare_idle_snapshots(before, report)
            write_artifact(output / "device-memory-comparison.json", (json.dumps(comparison, indent=2, sort_keys=True)+"\n").encode())
            print("Idle heap comparison:", json.dumps(comparison, sort_keys=True))
        return 1 if "parse_error" in report else 0
    except (OSError, ValueError, KeyError, TypeError, HostSetupError, subprocess.SubprocessError) as exc:
        print(f"FlipIAM diagnostic: {exc}", file=sys.stderr)
        return 1


def launch_refusal(report, *, startup_test=False):
    """Separate explicit hardware smoke testing from full-scope release gating.

    A test can waive ONLY the full-scope policy, never identity, package,
    startup or completeness checks. Device-side module/worker guards stay active.
    """
    assessment = report.get("assessment", {})
    if not report.get("firmware_match", False):
        return "connected firmware is not verified as Weave 1.0.7 or later"
    if flipiam_active(report):
        return "FlipIAM is still running; close it with Back before launching again"
    if not assessment.get("launch_preflight_ok", False):
        return "startup memory budget unavailable or insufficient"
    modes = assessment.get("mode_recommended_bytes", {})
    required = {"startup", "pin", "fido_usb", "fido_ble", "fido_nfc", "cards",
                "backup", "companion", "ui_action", "piv_single", "piv_profile",
                "openpgp_profile", "ssh_profile", "challenge", "pin_recovery"}
    if not required.issubset(modes):
        return "incomplete full-scope memory evidence"
    over = assessment.get("modes_over_budget")
    if not isinstance(over, list):
        return "incomplete full-scope memory evidence"
    if not startup_test:
        if over:
            return "full-scope memory budget exceeded in " + ", ".join(over)
        if not assessment.get("full_scope_preflight_ok", False):
            return "incomplete full-scope memory evidence"
    return None


def launch_built(*launch):
    # Weave desktop libère l'USB le temps du lancement puis se reconnecte
    request = Path(tempfile.gettempdir()) / "weave-usb-release"
    ack = request.with_name(request.name + ".ack")
    try:
        request.write_text(str(os.getpid()))
        for _ in range(20):
            if ack.is_file():
                time.sleep(0.5)
                break
            time.sleep(0.15)
        return _launch_built(*launch)
    finally:
        request.unlink(missing_ok=True)


def _launch_built(args, launch_python, runner, env, target, data, expected_source):
    output = target.parent
    try:
        report = device_memory(launch_python, args.port, target, threads=True)
        assessment = report.get("assessment", {})
        refusal = launch_refusal(report, startup_test=args.startup_test)
        report["fap_sha256"] = hashlib.sha256(data).hexdigest()
        report["source_sha256"] = expected_source
        report["launch_policy"] = "startup-test" if args.startup_test else "full-scope"
        report["launch_authorized"] = refusal is None
        report["launch_refusal"] = refusal
        # Un lancement dev n'est jamais une preuve de validation complète
        report["release_validation"] = False
        write_artifact(output / "device-memory.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
        if refusal:
            print("Launch refused: " + refusal + ". No FAP uploaded.", file=sys.stderr)
            if assessment.get("launch_preflight_ok") and assessment.get("modes_over_budget") and report.get("firmware_match") and not args.startup_test:
                print("For a development startup test: python fbt.py launch", file=sys.stderr)
            return 1
        if args.startup_test:
            print("DEVELOPMENT STARTUP TEST ONLY: full-scope validation is not claimed. Use disposable test profiles only. Runtime module and worker guards remain active.", file=sys.stderr, flush=True)
            print("Modes over reference budget: " + ", ".join(assessment["modes_over_budget"]), file=sys.stderr, flush=True)
        if target.read_bytes() != data or source_digest(ROOT) != expected_source:
            raise ValueError("Package or sources changed during device preflight")
        return subprocess.run([launch_python, str(runner), "-p", report["port"], "-s", str(target), "-t", "/ext/apps/USB/flipiam.fap"], cwd=ROOT, env=env, check=False).returncode
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"FlipIAM launcher invocation: {exc}", file=sys.stderr)
        return 1


def reuse_launch(args):
    """Revalidate a previously sealed build without relinking it."""
    try:
        home, archive = choose_sdk(args)
        if archive is not None:
            raise ValueError("Build once before using --reuse-build")
        home, symbols, runner, meta = sdk_selection(str(home))
        version, exports = sdk_exports(symbols)
        strict_sdk(ROOT, version, exports, meta)
        fingerprint = sdk_fingerprint(home, symbols, runner)
        source = source_digest(ROOT)
        target = ROOT / "build/flipiam.fap"
        report = target.parent / "memory.json"
        if any(p.is_symlink() for p in (target.parent, target, report)):
            raise ValueError("Unexpected build evidence symlink")
        data = target.read_bytes()
        recorded = json.loads(report.read_text())
        actual = build_metrics(data)
        if recorded.get("source_sha256") != source or any(recorded.get(k) != v for k,v in actual.items()):
            raise ValueError("Build source, image hashes or metrics changed; run build again")
        expected_sdk = {"version": meta.get("version"), "abi": list(version),
                        "api_sha256": fingerprint["api_symbols.csv"], "metadata_sha256": fingerprint}
        if recorded.get("sdk") != expected_sdk or seal(data) != data:
            raise ValueError("SDK or module seal changed; run build again")
        checked = validate_package(data, symbols, ROOT / "src/modules.c")
        if recorded.get("package_checks") != {name: {"imports": counts[0], "fast_relocations": counts[1]} for name, counts in checked.items()}:
            raise ValueError("Package checks changed; run build again")
        enforce_budgets(actual, args.max_static_bytes, args.max_section_bytes)
        env = dict(os.environ, UFBT_HOME=str(home))
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)
        python = prepare_runner(ROOT, runner, env, args.no_install)
        if sdk_fingerprint(home, symbols, runner) != fingerprint or target.read_bytes() != data or source_digest(ROOT) != source:
            raise ValueError("Build evidence changed during validation")
        print("Reusing verified build/flipiam.fap (no relink)", flush=True)
        return launch_built(args, python, runner, env, target, data, source)
    except (OSError, ValueError, KeyError, TypeError, struct.error, HostSetupError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"FlipIAM reuse build: {exc}", file=sys.stderr)
        return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "launch", "validate", "clean", "doctor", "diagnose", "native-prepare", "flash-diagnostic"))
    parser.add_argument("--port", default="auto", help="Flipper serial port for launch or diagnose")
    parser.add_argument("--snapshot", choices=("before", "during", "after"), help="save a named heap observation with diagnose")
    parser.add_argument("--reuse-build", action="store_true", help="launch the exact existing verified FAP without recompilation")
    parser.add_argument("--startup-test", action="store_true", help="development launch (default); not full-scope validation")
    parser.add_argument("--full-scope", action="store_true", help="require every mode to fit before launch")
    parser.add_argument("--rebuild", action="store_true", help="rebuild before launch instead of reusing verified build")
    parser.add_argument("--sdk-root", help="installed uFBT state root (contains current/); used for build and launch")
    parser.add_argument("--sdk-archive", type=Path, help="explicitly install this local SDK archive before building")
    parser.add_argument("--no-install", action="store_true", help="do not automatically provision the SDK or missing host Python packages")
    parser.add_argument("--max-static-bytes", type=positive_bytes, help="limit all-module static bytes plus configured stacks")
    parser.add_argument("--max-section-bytes", type=positive_bytes, help="limit the largest preloaded ELF section")
    parser.add_argument("--heap-budget-bytes", type=positive_bytes, default=124360, help="reference free heap for full-scope validation (default: measured Weave device)")
    parser.add_argument("--keep-fast-relocations", action="store_true", help="retain fast relocation tables (also the default for the bundled SDK)")
    parser.add_argument("--weave-root", type=Path, help="complete Weave project root for native-prepare or flash-diagnostic")
    args = parser.parse_args()
    if args.full_scope or args.rebuild:
        if args.command != "launch": parser.error("--full-scope and --rebuild require launch")
    if args.command == "launch":
        if args.full_scope and args.startup_test: parser.error("conflicting launch policies")
        if args.rebuild and args.reuse_build: parser.error("conflicting build policies")
        args.startup_test = not args.full_scope
        args.reuse_build = not args.rebuild
    if args.snapshot and args.command != "diagnose":
        parser.error("--snapshot is only valid with diagnose")
    if args.reuse_build and (args.command != "launch" or args.sdk_archive or args.weave_root or args.keep_fast_relocations):
        parser.error("--reuse-build requires launch without SDK archive or build-only overrides")
    if args.startup_test and args.command != "launch":
        parser.error("--startup-test is only valid with launch")
    if args.command == "flash-diagnostic":
        if args.weave_root is None or args.sdk_archive or args.sdk_root:
            parser.error("flash-diagnostic requires --weave-root, not an SDK")
        from tools.native_build import layout
        try:
            weave, _ = layout(args.weave_root)
            return subprocess.run([sys.executable, str(weave / "fbt.py"), "flash-diagnostic"],
                                  cwd=weave, check=False).returncode
        except (OSError, ValueError) as exc:
            print(f"Flash diagnostic failed: {exc}", file=sys.stderr)
            return 1
    if args.command == "native-prepare":
        if args.weave_root is None or args.sdk_archive or args.sdk_root:
            parser.error("native-prepare requires --weave-root, not an SDK")
        from tools.native_build import prepare
        try:
            dest = prepare(ROOT, args.weave_root)
        except (OSError, ValueError) as exc:
            print(f"Native preparation failed: {exc}", file=sys.stderr)
            return 1
        print(f"Prepared internal application: {dest} (no firmware build or flash performed)")
        print("Staged only; default firmware is unchanged. From Weave: python fbt.py flash-diagnostic")
        return 0
    if args.weave_root is not None:
        parser.error("--weave-root requires native-prepare or flash-diagnostic")
    if args.command == "validate" and args.heap_budget_bytes > 124360:
        parser.error("release validation cannot exceed the reference free heap of 124360 bytes")
    if args.sdk_archive and args.command in ("clean", "doctor", "diagnose"):
        parser.error("--sdk-archive requires build, launch or validate")
    if args.command == "clean":
        return clean()
    if args.command == "doctor":
        return doctor(args)
    if args.command == "diagnose":
        return diagnose(args)
    if args.reuse_build:
        return reuse_launch(args)
    # Invalider anciens outputs publiés même si preflight échoue
    try:
        output = ROOT / "build"
        if output.is_symlink() or (ROOT / "dist").is_symlink():
            raise ValueError("refusing build output directory symlink")
        for name in ("flipiam.fap", "memory.json", "device-memory.json"):
            (output / name).unlink(missing_ok=True)
        (ROOT / "dist" / "flipiam.fap").unlink(missing_ok=True)
    except (OSError, ValueError) as exc:
        print(f"FlipIAM output preflight: {exc}", file=sys.stderr)
        return 1
    try:
        selected, selected_archive = choose_sdk(args)
        if selected.name == "current" and (selected/"components.json").is_file():
            selected = selected.parent
        if selected_archive:
            archive = selected_archive.expanduser().resolve(strict=True)
            if not archive.is_file():
                raise ValueError("SDK archive must be a regular file")
            check_sdk_archive(archive)
            ufbt = ensure_ufbt(ROOT, args.no_install)
            print(f"Installing selected local SDK: {archive} -> {selected}", flush=True)
            install_env = dict(os.environ, UFBT_HOME=str(selected))
            install_env.pop("PYTHONHOME", None)
            install_env.pop("PYTHONPATH", None)
            if archive == (ROOT/BUNDLED_SDK).resolve() and (selected/'current').exists() and not (selected/'current'/'ufbt_state.json').is_file():
                # uFBT ne peut pas redéployer ss metadata d'état après install coupée
                shutil.rmtree(selected/'current')
            result = subprocess.run([ufbt, "update", "--hw-target=f7", "--local=" + str(archive)], cwd=ROOT,
                                    env=install_env, check=False)
            if result.returncode:
                return result.returncode
            if archive == (ROOT/BUNDLED_SDK).resolve() and not installed_bundle_matches(selected, archive):
                raise ValueError('Deployed SDK does not match the bundled SDK')
        if not (selected/"current"/"components.json").is_file():
            raise ValueError(f"No installed SDK at {selected}. Use the bundled SDK with python fbt.py build (without SDK overrides).")
        home, symbols, runner, sdk_meta = sdk_selection(str(selected))
        version, exports = sdk_exports(symbols)
        if args.command == "validate":
            strict_sdk(ROOT, version, exports, sdk_meta)
        print(f"SDK: {home} — ABI {version[0]}.{version[1]}", flush=True)
        if version != EXPECTED_SDK or sdk_meta.get("version") != EXPECTED_FIRMWARE:
            raise ValueError("Wrong SDK. Use the bundled SDK with python fbt.py build (without SDK overrides).")
        env = dict(os.environ, UFBT_HOME=str(home))
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)
        ufbt = ensure_ufbt(ROOT, args.no_install)
        launch_python = prepare_runner(ROOT, runner, env, args.no_install)
        # Pas de dist périmé accepté après build nominalement OK
        if (ROOT/"dist").is_symlink() or (ROOT/"build").is_symlink():
            raise ValueError("refusing build output directory symlink")
        (ROOT/"dist"/"flipiam.fap").unlink(missing_ok=True)
        (ROOT/"dist"/"flipiam_fido_runtime.fap").unlink(missing_ok=True)
        (ROOT/"dist"/"flipiam_card_runtime.fap").unlink(missing_ok=True)
        # Garder la symbol table choisie ; refuser switch SDK pendant build
        sdk_before = sdk_fingerprint(home, symbols, runner)
        source_before = source_digest(ROOT)
    except (OSError, ValueError, KeyError, TypeError, HostSetupError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"FlipIAM SDK/build preflight: {exc}", file=sys.stderr)
        return 1
    source = ROOT / "dist" / "flipiam.fap"
    try:
        result = subprocess.run([ufbt], cwd=ROOT, env=env, check=False)
    except OSError as exc:
        print(f"FlipIAM compiler invocation: {exc}", file=sys.stderr)
        source.unlink(missing_ok=True)
        return 1
    if result.returncode:
        source.unlink(missing_ok=True)
        return result.returncode
    # uFBT utilise dist en interne (aussi lancement USB), publier FAP à part après succès
    source = ROOT / "dist" / "flipiam.fap"
    if not source.is_file():
        print(f"Expected uFBT output not found: {source}", file=sys.stderr)
        return 1
    try:
        after_home, after_symbols, after_runner, after_meta = sdk_selection(str(home))
        if (after_home, after_symbols, after_runner, after_meta) != (home, symbols, runner, sdk_meta) or sdk_fingerprint(home, symbols, runner) != sdk_before:
            raise ValueError("SDK changed during build")
        if source.is_symlink():
            raise ValueError("refusing FAP output symlink")
        if source_digest(ROOT) != source_before:
            raise ValueError("Sources changed during build")
        # Loader Weave lit tables fast sur SD, on les garde ac SDK embarqué
        matching_weave = version == EXPECTED_SDK and sdk_meta.get("version") == EXPECTED_FIRMWARE
        raw=stream_relocations(source.read_bytes(), rewrite=not (args.keep_fast_relocations or matching_weave))
        if "flipiam_fido_runtime" in (ROOT / "application.fam").read_text():
            runtime=ROOT / "dist/flipiam_fido_runtime.fap"
            if not runtime.is_file() or runtime.is_symlink():raise ValueError("Missing compiled exclusive FIDO runtime")
            child=stream_relocations(runtime.read_bytes(),rewrite=not (args.keep_fast_relocations or matching_weave))
            card_child=None
            if "flipiam_card_runtime" in (ROOT / "application.fam").read_text():
                card_runtime=ROOT / "dist/flipiam_card_runtime.fap"
                if not card_runtime.is_file() or card_runtime.is_symlink():raise ValueError("Missing compiled exclusive CCID runtime")
                card_child=stream_relocations(card_runtime.read_bytes(),rewrite=not (args.keep_fast_relocations or matching_weave))
            raw=embed_runtime(raw,child,card_child)
        sealed = seal(raw)
        checked = validate_package(sealed, symbols, ROOT/"src/modules.c")
        metrics = build_metrics(sealed)
        if matching_weave:
            streamed = build_metrics(sealed, weave_streaming=True)
            metrics["weave_streaming_estimate"] = {
                "images": streamed["images"],
                "mode_lower_bounds_bytes": streamed.get("mode_lower_bounds_bytes", {}),
                "limitations": "Estimate for the Weave loader source; the generic preflight remains unchanged until device evidence exists."}
            print("Weave streaming estimate (not a launch gate):", streamed.get("mode_lower_bounds_bytes", {}), flush=True)
        for image_name, image in metrics["images"].items():
            largest = sorted(image["sections"].items(), key=lambda item: -item[1])[:10]
            print(f"Largest allocated sections ({image_name}): {largest}", flush=True)
        enforce_budgets(metrics, args.max_static_bytes, args.max_section_bytes)
        scenarios=metrics.get("mode_lower_bounds_bytes",{})
        margin=16*1024
        metrics["heap_budget_policy"]={"reference_free_bytes":args.heap_budget_bytes,"headroom_bytes":margin,"over_budget":{name:size+margin-args.heap_budget_bytes for name,size in scenarios.items() if size+margin>args.heap_budget_bytes},"complete_target_metadata":"piv_slot" in metrics.get("target_struct_bytes",{}),"limitations":"Reference heap only; no device RAM-fit guarantee."}
        metrics["source_sha256"] = source_before
        metrics["sdk"] = {"version": sdk_meta.get("version"), "abi": list(version),
                          "api_sha256": sdk_before["api_symbols.csv"], "metadata_sha256": sdk_before}
        metrics["package_checks"] = {name: {"imports": counts[0], "fast_relocations": counts[1]}
                                     for name, counts in checked.items()}
        if source_digest(ROOT) != source_before:
            raise ValueError("Sources changed during package validation")
        write_artifact(source, sealed)
    except (ValueError, OSError, KeyError, TypeError, struct.error) as exc:
        print(f"FlipIAM: package validation failed: {exc}", file=sys.stderr)
        source.unlink(missing_ok=True)
        return 1
    output = ROOT / "build"
    if output.is_symlink():
        print("Refusing to write through a build directory symlink.", file=sys.stderr)
        return 1
    target = output / "flipiam.fap"
    try:
        output.mkdir(exist_ok=True)
        write_artifact(output / "memory.json", (json.dumps(metrics, indent=2, sort_keys=True) + "\n").encode())
        write_artifact(target, sealed)
        if source_digest(ROOT) != source_before:
            raise ValueError("Sources changed during publication")
    except (OSError, ValueError) as exc:
        target.unlink(missing_ok=True)
        (output / "memory.json").unlink(missing_ok=True)
        source.unlink(missing_ok=True)
        print(f"FlipIAM: publication failed: {exc}", file=sys.stderr)
        return 1
    print(f"FlipIAM: {target.relative_to(ROOT)}", flush=True)
    if args.command == "validate":
        policy=metrics["heap_budget_policy"]
        if not policy["complete_target_metadata"] or policy["over_budget"]:
            print("Full-scope memory validation failed: "+json.dumps(policy,sort_keys=True),file=sys.stderr)
            return 1
    if args.command == "launch":
        return launch_built(args, launch_python, runner, env, target, sealed, source_before)
    return 0


if __name__ == "__main__":
    sys.exit(main())
