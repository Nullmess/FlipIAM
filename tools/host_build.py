"""Cross-platform, project-local preparation of the uFBT host tools."""
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys


class HostSetupError(RuntimeError):
    pass


RUNNER_PACKAGES = ("colorlog", "pyserial")


def sdk_home(override=None, *, for_install=False):
    explicit = override or os.environ.get("UFBT_HOME")
    if explicit:
        return Path(explicit).expanduser().absolute()
    weave = Path.home()/".ufbt-weave"
    default = Path.home()/".ufbt"
    if for_install or (weave/"current"/"components.json").is_file():
        return weave.absolute()
    return default.absolute()


def host_layout(root, system=None):
    system = system or platform.system()
    if system not in ("Linux", "Windows", "Darwin"):
        raise HostSetupError(f"Unsupported build host: {system}")
    base = root/".ufbt"/"host-python"
    scripts = base/("Scripts" if system == "Windows" else "bin")
    return base, scripts/("python.exe" if system == "Windows" else "python"), scripts/("ufbt.exe" if system == "Windows" else "ufbt")


def local_python(root):
    base, python, _ = host_layout(root)
    if base.is_symlink() or base.parent.is_symlink():
        raise HostSetupError("Refusing a symlinked managed environment")
    if not python.is_file():
        print(f"Preparing local Python environment: {base}", flush=True)
        try:
            subprocess.run([sys.executable, "-I", "-m", "venv", str(base)], check=True)
        except subprocess.CalledProcessError as exc:
            raise HostSetupError("Cannot create local venv; your Python installation must include venv and ensurepip.") from exc
    if not python.is_file():
        raise HostSetupError("Local Python environment is incomplete")
    return str(python)


def install(root, packages):
    python = local_python(root)
    print("Preparing host dependencies: " + ", ".join(packages), flush=True)
    try:
        subprocess.run([python, "-I", "-m", "pip", "--disable-pip-version-check", "--no-input",
                        "install", *packages], check=True)
    except subprocess.CalledProcessError as exc:
        raise HostSetupError("Host dependency installation failed; check PyPI access and the Python version.") from exc
    return python


def find_ufbt(root):
    base, _, local_ufbt = host_layout(root)
    existing = shutil.which("ufbt")
    if existing:
        return existing
    if not base.is_symlink() and not base.parent.is_symlink() and local_ufbt.is_file():
        return str(local_ufbt)
    return None


def ensure_ufbt(root, no_install=False):
    existing = find_ufbt(root)
    if existing:
        return existing
    _, _, local_ufbt = host_layout(root)
    if no_install:
        raise HostSetupError("uFBT is missing and automatic installation is disabled")
    install(root, ("ufbt",))
    if not local_ufbt.is_file():
        raise HostSetupError("uFBT installation did not provide the expected executable")
    return str(local_ufbt)


def probe_runner(python, runner, env):
    # --help teste imports SDK + parsing args, sans accès USB
    result = subprocess.run([python, str(runner), "--help"], cwd=runner.parent,
                            env=env, capture_output=True, text=True, errors="replace",
                            timeout=30, check=False)
    return result.returncode == 0, result.stderr.strip() or result.stdout.strip()


def prepare_runner(root, runner, env, no_install=False):
    base, python, _ = host_layout(root)
    if base.is_symlink() or base.parent.is_symlink():
        raise HostSetupError("Refusing a symlinked managed environment")
    candidates = [sys.executable]
    if python.is_file() and str(python) not in candidates:
        candidates.insert(0, str(python))
    detail = ""
    for candidate in candidates:
        try:
            ok, detail = probe_runner(candidate, runner, env)
        except OSError as exc:
            detail = str(exc)
            continue
        if ok:
            print(f"Host launcher ready: {candidate}", flush=True)
            return candidate
    if no_install:
        raise HostSetupError("SDK launcher preflight failed (automatic installation disabled): " + detail)
    candidate = install(root, RUNNER_PACKAGES)
    ok, detail = probe_runner(candidate, runner, env)
    if not ok:
        raise HostSetupError("SDK launcher preflight still fails: " + detail)
    print(f"Host launcher ready: {candidate}", flush=True)
    return candidate
