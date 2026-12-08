"""Build standalone native desktop packages for Dae-Wings across macOS, Linux, and Windows."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _read_version() -> str:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _normalize_platform(raw: str | None) -> str:
    if raw:
        val = raw.strip().lower()
        if val in {"macos", "darwin", "mac"}:
            return "macos"
        if val in {"linux", "ubuntu"}:
            return "linux"
        if val in {"windows", "win", "win32"}:
            return "windows"
        raise ValueError(f"unsupported platform: {raw}")
    sys_plat = sys.platform.lower()
    if sys_plat == "darwin":
        return "macos"
    if sys_plat.startswith("win"):
        return "windows"
    return "linux"


def _normalize_arch() -> str:
    machine = platform.machine().lower()
    if machine in {"arm64", "aarch64"}:
        return "arm64"
    if machine in {"x86_64", "amd64"}:
        return "x86_64"
    return machine or "unknown"


def _run(cmd: list[str], *, cwd: Path = REPO_ROOT) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=str(cwd), check=True)


def _zip_directory(source_dir: Path, zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(source_dir.rglob("*")):
            if file_path.is_dir():
                continue
            rel = file_path.relative_to(source_dir.parent)
            info = zipfile.ZipInfo(str(rel))
            info.external_attr = (file_path.stat().st_mode & 0xFFFF) << 16
            zf.writestr(info, file_path.read_bytes())


def _write_linux_extras(bundle_dir: Path) -> None:
    desktop = bundle_dir / "dae-wings.desktop"
    desktop.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Dae-Wings\n"
        "Comment=Standalone Local-first Personal Agent & Memory Nebula\n"
        "Exec=%h/.local/bin/dae-wings\n"
        "Terminal=false\n"
        "Categories=Utility;Development;\n",
        encoding="utf-8",
    )
    install_sh = bundle_dir / "install.sh"
    install_sh.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
        'mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"\n'
        'ln -sf "$DIR/Dae-Wings" "$HOME/.local/bin/dae-wings"\n'
        'cp "$DIR/dae-wings.desktop" "$HOME/.local/share/applications/dae-wings.desktop"\n'
        'echo "Installed standalone Dae-Wings desktop app to $HOME/.local/bin/dae-wings"\n',
        encoding="utf-8",
    )
    install_sh.chmod(0o755)


def _write_windows_extras(bundle_dir: Path) -> None:
    (bundle_dir / "Launch-Dae-Wings.bat").write_text(
        "@echo off\r\n"
        "cd /d \"%~dp0\"\r\n"
        "start \"\" \"%~dp0Dae-Wings.exe\"\r\n",
        encoding="utf-8",
    )
    (bundle_dir / "Launch-Dae-Wings-LAN-Server.bat").write_text(
        "@echo off\r\n"
        "cd /d \"%~dp0\"\r\n"
        "echo Starting headless Dae-Wings server on 0.0.0.0:13475 for LAN/Tailscale sync...\r\n"
        "\"%~dp0Dae-Wings.exe\" --server --host 0.0.0.0 --port 13475\r\n",
        encoding="utf-8",
    )


def build_desktop(target_platform: str, version: str, output_dir: Path, *, skip_smoke_test: bool) -> list[Path]:
    arch = _normalize_arch()
    build_root = REPO_ROOT / "build" / "pyinstaller"
    dist_dir = build_root / "dist"
    work_dir = build_root / "work"
    spec_dir = build_root / "spec"
    shutil.rmtree(build_root, ignore_errors=True)
    dist_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    sep = os.pathsep
    templates_src = REPO_ROOT / "src" / "daedalus" / "service" / "templates"
    static_src = REPO_ROOT / "src" / "daedalus" / "service" / "static"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--name",
        "Dae-Wings",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--paths",
        str(REPO_ROOT / "src"),
        "--add-data",
        f"{templates_src}{sep}daedalus/service/templates",
        "--add-data",
        f"{static_src}{sep}daedalus/service/static",
        "--collect-submodules",
        "daedalus",
        "--collect-submodules",
        "uvicorn",
        "--collect-submodules",
        "webview",
        "--collect-data",
        "webview",
        "--hidden-import",
        "fastapi",
        "--hidden-import",
        "jinja2",
        "--hidden-import",
        "starlette",
        "--hidden-import",
        "pydantic",
    ]
    if target_platform == "macos":
        cmd.extend([
            "--windowed",
            "--osx-bundle-identifier",
            "com.daewings.desktop",
            "--hidden-import",
            "webview.platforms.cocoa",
            "--hidden-import",
            "objc",
            "--hidden-import",
            "WebKit",
            "--hidden-import",
            "Cocoa",
        ])
    elif target_platform == "windows":
        cmd.extend([
            "--windowed",
            "--hidden-import",
            "webview.platforms.edgechromium",
            "--hidden-import",
            "webview.platforms.winforms",
            "--hidden-import",
            "clr",
            "--collect-all",
            "pythonnet",
            "--collect-all",
            "clr_loader",
        ])
    elif target_platform == "linux":
        cmd.extend([
            "--hidden-import",
            "webview.platforms.gtk",
            "--hidden-import",
            "gi",
            "--hidden-import",
            "gi.repository",
        ])

    cmd.append(str(REPO_ROOT / "scripts" / "wings_launcher.py"))
    _run(cmd)

    if target_platform == "macos":
        app_dir = dist_dir / "Dae-Wings.app"
        exe_path = app_dir / "Contents" / "MacOS" / "Dae-Wings"
    elif target_platform == "windows":
        bundle_dir = dist_dir / "Dae-Wings"
        exe_path = bundle_dir / "Dae-Wings.exe"
    else:
        bundle_dir = dist_dir / "Dae-Wings"
        exe_path = bundle_dir / "Dae-Wings"

    if not exe_path.is_file():
        raise FileNotFoundError(f"built executable not found: {exe_path}")

    if not skip_smoke_test:
        _run([str(exe_path), "--smoke-test", "--check-webview"])

    artifacts: list[Path] = []
    stem = f"Dae-Wings-v{version}-{target_platform}-{arch}"

    if target_platform == "macos":
        zip_path = output_dir / f"{stem}.zip"
        dmg_path = output_dir / f"{stem}.dmg"
        if shutil.which("ditto"):
            _run(["ditto", "-c", "-k", "--keepParent", str(app_dir), str(zip_path)])
        else:
            _zip_directory(app_dir, zip_path)
        artifacts.append(zip_path)
        if shutil.which("hdiutil"):
            dmg_stage = build_root / "dmg_stage"
            dmg_stage.mkdir(parents=True, exist_ok=True)
            _run(["ditto", str(app_dir), str(dmg_stage / "Dae-Wings.app")])
            apps_link = dmg_stage / "Applications"
            if not apps_link.exists():
                apps_link.symlink_to("/Applications")
            _run([
                "hdiutil",
                "create",
                "-volname",
                f"Dae-Wings v{version}",
                "-srcfolder",
                str(dmg_stage),
                "-ov",
                "-format",
                "UDZO",
                str(dmg_path),
            ])
            artifacts.append(dmg_path)
    elif target_platform == "linux":
        _write_linux_extras(bundle_dir)
        tar_path = output_dir / f"{stem}.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(bundle_dir, arcname=f"Dae-Wings-v{version}")
        artifacts.append(tar_path)
    elif target_platform == "windows":
        _write_windows_extras(bundle_dir)
        zip_path = output_dir / f"{stem}.zip"
        _zip_directory(bundle_dir, zip_path)
        artifacts.append(zip_path)

    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package Dae-Wings standalone desktop installers")
    parser.add_argument("--platform", default=None, help="macos | linux | windows")
    parser.add_argument("--version", default=None)
    parser.add_argument("--output-dir", default="release-assets")
    parser.add_argument("--skip-smoke-test", action="store_true")
    args = parser.parse_args(argv)

    target_platform = _normalize_platform(args.platform)
    version = args.version or _read_version()
    out_dir = (REPO_ROOT / args.output_dir).resolve()
    artifacts = build_desktop(
        target_platform,
        version,
        out_dir,
        skip_smoke_test=args.skip_smoke_test,
    )
    for item in artifacts:
        print(f"packaged: {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
