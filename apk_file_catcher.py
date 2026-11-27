#!/usr/bin/env python3
"""
APK FILE CATCHER v1.2
Universal static inspector and file categorizer for APK / XAPK / APKS / ZIP archives.
Groups entries into Code Files, Asset Files, Model Files, and clean API Endpoints.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

__version__ = "1.2.0"

# ================= ANSI PALETTE =================
G = "\033[38;5;46m"     # Hacker Neon Green
DG = "\033[38;5;22m"    # Dark Green
C = "\033[38;5;51m"     # Cyber Cyan
R = "\033[38;5;196m"    # Alert Red
Y = "\033[38;5;226m"    # Warning Yellow
M = "\033[38;5;201m"    # Magenta Accent
W = "\033[38;5;255m"    # Bright White
GR = "\033[38;5;242m"   # Gray
B = "\033[1m"           # Bold
RST = "\033[0m"

CODE_EXTS = {
    ".dex", ".smali", ".java", ".kt", ".kts", ".py", ".js", ".ts",
    ".html", ".css", ".json", ".yaml", ".yml", ".toml",
    ".sh", ".so", ".dll", ".lua", ".c", ".cpp", ".h", ".gradle", ".pro"
}

NOISE_OR_ASSET_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico",
    ".ogg", ".wav", ".mp3", ".m4a", ".aac", ".flac",
    ".ttf", ".otf", ".woff", ".woff2",
    ".bundle", ".assets", ".ress", ".pak", ".utoc", ".ucas",
    ".uasset", ".uexp", ".pck", ".obb", ".bin", ".dat", ".arsc",
    ".version", ".txt", ".md", ".prof", ".profm"
}

MODEL_EXTS = {
    ".glb", ".gltf", ".fbx", ".obj", ".dae", ".stl",
    ".ply", ".usdz", ".babylon", ".3ds", ".blend"
}

API_SCAN_EXTS = {
    ".json", ".js", ".ts", ".html", ".xml", ".cfg",
    ".conf", ".ini", ".properties", ".yaml", ".yml", ".smali"
}

NOISE_URL_SUBSTRINGS = (
    "apache.org/licenses",
    "schemas.android.com",
    "w3.org/",
    "fontello.com",
    "fontawesome.com",
    "github.com/google/flatbuffers",
    "creativecommons.org",
    "opensource.org",
    "iana.org",
    "xmlns.com",
)


def get_search_dirs() -> list[Path]:
    """Return candidate directories for locating target archives across platforms."""
    dirs = [
        Path.cwd(),
        Path.home() / "Downloads",
        Path.home() / "storage/downloads",
        Path("/sdcard/Download"),
        Path("/storage/emulated/0/Download"),
        Path("/sdcard"),
    ]
    unique_dirs = []
    seen = set()
    for d in dirs:
        key = str(d)
        if key not in seen:
            seen.add(key)
            unique_dirs.append(d)
    return unique_dirs


def get_default_output_base() -> Path:
    """Choose a writable output base directory (Android Download if available, else CWD)."""
    for candidate in [Path("/sdcard/Download"), Path("/storage/emulated/0/Download"), Path.home() / "Downloads"]:
        if candidate.exists() and os.access(candidate, os.W_OK):
            return candidate
    return Path.cwd()


def print_top_header():
    os.system("cls" if os.name == "nt" else "clear")
    print(f"{B}{C}")
    print("   █████╗ ██████╗ ██╗  ██╗    ███████╗██╗██╗     ███████╗")
    print("  ██╔══██╗██╔══██╗██║ ██╔╝    ██╔════╝██║██║     ██╔════╝")
    print("  ███████║██████╔╝█████╔╝     █████╗  ██║██║     █████╗  ")
    print("  ██╔══██║██╔═══╝ ██╔═██╗     ██╔══╝  ██║██║     ██╔══╝  ")
    print("  ██║  ██║██║     ██║  ██╗    ██║     ██║███████╗███████╗")
    print("  ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝    ╚═╝     ╚═╝╚══════╝╚══════╝")
    print("   ██████╗ █████╗ ████████╗ ██████╗██╗  ██╗███████╗██████╗ ")
    print("  ██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗")
    print("  ██║     ███████║   ██║   ██║     ███████║█████╗  ██████╔╝")
    print("  ██║     ██╔══██║   ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗")
    print("  ╚██████╗██║  ██║   ██║   ╚██████╗██║  ██║███████╗██║  ██║")
    print(f"   ╚═════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝{RST}")
    print(f"{DG}{'═' * 62}{RST}")


def print_hacker_env(target_name: str = "NONE"):
    print(f"\n{DG}┌──[{G}operator@apk-catcher{DG}]──[{C}v{__version__}{DG}]──[{Y}CLEAN_INSPECTOR{DG}]")
    print(f"{DG}│ {G}target_apk   :{W} {target_name}")
    print(f"{DG}│ {G}scopes       :{C} CODE / ASSETS / 3D_MODELS / API_ENDPOINTS")
    print(f"{DG}│ {G}env_state    :{G} READY // NOISE_FILTER_ACTIVE{RST}")


def resolve_apk_path(raw_input: str) -> Path | None:
    cleaned = raw_input.strip().strip('"').strip("'")
    if not cleaned:
        return None

    direct = Path(cleaned).expanduser()
    if direct.exists() and direct.is_file():
        return direct

    search_dirs = get_search_dirs()
    candidates = []
    for base in search_dirs:
        if not base.exists():
            continue
        candidates.append(base / cleaned)
        if not Path(cleaned).suffix:
            for ext in [".apk", ".xapk", ".apks", ".zip"]:
                candidates.append(base / f"{cleaned}{ext}")

    for cand in candidates:
        if cand.exists() and cand.is_file():
            return cand

    target_lower = Path(cleaned).name.lower()
    for base in search_dirs:
        if not base.exists():
            continue
        for root, _, files in os.walk(base):
            for fname in files:
                if fname.lower() == target_lower:
                    return Path(root) / fname

    return None


def detect_model_by_header(data: bytes, filename: str) -> bool:
    ext = Path(filename).suffix.lower()
    if ext in MODEL_EXTS:
        return True
    if len(data) >= 12 and data[:4] == b"glTF":
        return True
    if data.startswith(b"Kaydara FBX Binary  \x00") or b"FBXVersion:" in data[:2048]:
        return True
    if b"<COLLADA" in data[:4096]:
        return True
    if data.startswith(b"ply\n") or data.startswith(b"ply\r\n"):
        return True
    sample = data[:4096].decode("utf-8", errors="ignore")
    if re.search(r"(?m)^v\s+-?\d+(\.\d+)?\s+-?\d+(\.\d+)?", sample) and re.search(r"(?m)^f\s+\d+", sample):
        return True
    return False


def is_noise_file(entry_name: str, ext: str) -> bool:
    lower_name = entry_name.lower()
    base_upper = Path(entry_name).stem.upper()
    if base_upper in {"LICENSE", "NOTICE", "COPYING", "README", "CHANGELOG"}:
        return True
    if ext in {".ttf", ".otf", ".woff", ".woff2", ".version"}:
        return True
    if lower_name.startswith("meta-inf/") and (ext in {".txt", ".version", ".sf", ".rsa", ".dsa", ".ec"}):
        return True
    return False


def is_clean_url(url: str) -> bool:
    cleaned = url.strip(".,;\"')]>")
    lower = cleaned.lower()
    if lower.count("http://") + lower.count("https://") > 1:
        return False
    if any(bad in lower for bad in NOISE_URL_SUBSTRINGS):
        return False
    if len(cleaned) > 180 or len(cleaned) < 10:
        return False
    return True


def extract_api_endpoints(text: str) -> list[str]:
    found = set()
    urls = re.findall(r"https?://[^\s\"'<>\\)\]}]+", text)
    for u in urls:
        if is_clean_url(u):
            found.add(u.strip(".,;\"')]>"))

    paths = re.findall(r"/(?:api|v[1-9]|graphql|oauth|auth|webhook|socket|rest)/[A-Za-z0-9_./\-?=&%]+", text)
    for p in paths:
        p_clean = p.strip(".,;\"')]>")
        if 5 <= len(p_clean) <= 140:
            found.add(p_clean)

    return sorted(found)[:25]


def analyze_apk(apk_path: Path) -> dict:
    report = {
        "apk_path": apk_path,
        "code_files": [],
        "asset_files": [],
        "model_files": [],
        "api_entries": [],
        "all_entries": [],
    }

    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue

            entry_name = info.filename
            ext = Path(entry_name).suffix.lower()

            try:
                with zf.open(info) as f:
                    sample = f.read(512 * 1024)
            except Exception:
                sample = b""

            item = {
                "name": entry_name,
                "size": info.file_size,
                "ext": ext or "no_ext",
            }
            report["all_entries"].append(item)

            if detect_model_by_header(sample, entry_name):
                report["model_files"].append(item)
            elif is_noise_file(entry_name, ext) or ext in NOISE_OR_ASSET_EXTS:
                report["asset_files"].append(item)
            elif ext in CODE_EXTS or entry_name.startswith("lib/"):
                report["code_files"].append(item)
            else:
                report["asset_files"].append(item)

            # API scan only on relevant config/code/markup files (skip fonts/licenses/binaries)
            if not is_noise_file(entry_name, ext) and ext in API_SCAN_EXTS and info.file_size < 2 * 1024 * 1024:
                try:
                    decoded = sample.decode("utf-8", errors="ignore")
                    endpoints = extract_api_endpoints(decoded)
                    if endpoints:
                        report["api_entries"].append({
                            "file": entry_name,
                            "endpoints": endpoints,
                        })
                except Exception:
                    pass

    return report


def print_section(title: str, color: str, entries: list[dict], limit: int = 12):
    print(f"\n{color}[+] {title} ({len(entries)}){RST}")
    if not entries:
        print(f"  {GR}(none detected){RST}")
        return
    for idx, item in enumerate(entries[:limit], start=1):
        print(f"  {W}{idx:02d}.{RST} {item['name']} {GR}[{item['size']} B]{RST}")
    if len(entries) > limit:
        print(f"  {GR}... +{len(entries) - limit} more files{RST}")


def print_api_section(api_entries: list[dict], limit: int = 8):
    total_eps = sum(len(x["endpoints"]) for x in api_entries)
    print(f"\n{M}[+] API FILES & ENDPOINTS ({len(api_entries)} files / {total_eps} endpoints){RST}")
    if not api_entries:
        print(f"  {GR}(no clean API URLs/routes detected in config/code entries){RST}")
        return
    for idx, entry in enumerate(api_entries[:limit], start=1):
        print(f"  {W}{idx:02d}.{RST} {C}{entry['file']}{RST}")
        for ep in entry["endpoints"][:4]:
            print(f"      {G}->{RST} {ep}")
    if len(api_entries) > limit:
        print(f"  {GR}... +{len(api_entries) - limit} more API-matched files{RST}")


def save_full_dump(report: dict, custom_out: Path | None = None) -> Path:
    apk_path: Path = report["apk_path"]
    base_out = custom_out if custom_out else get_default_output_base()
    out_dir = base_out / f"ApkFileCatcher_{apk_path.stem}"

    code_dir = out_dir / "code_files"
    asset_dir = out_dir / "asset_files"
    model_dir = out_dir / "models_files"
    api_dir = out_dir / "api_files"

    for d in (code_dir, asset_dir, model_dir, api_dir):
        d.mkdir(parents=True, exist_ok=True)

    code_names = {x["name"] for x in report["code_files"]}
    model_names = {x["name"] for x in report["model_files"]}

    copied = 0
    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            fname = info.filename
            if fname in model_names:
                dest = model_dir / fname
            elif fname in code_names:
                dest = code_dir / fname
            else:
                dest = asset_dir / fname

            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
            copied += 1

    api_summary = {
        "tool": "APK FILE CATCHER",
        "version": __version__,
        "target_apk": str(apk_path),
        "counts": {
            "code_files": len(report["code_files"]),
            "asset_files": len(report["asset_files"]),
            "model_files": len(report["model_files"]),
            "api_matched_files": len(report["api_entries"]),
            "total_files": len(report["all_entries"]),
        },
        "api_entries": report["api_entries"],
        "models": [x["name"] for x in report["model_files"]],
    }
    with open(api_dir / "api_and_summary.json", "w", encoding="utf-8") as f:
        json.dump(api_summary, f, indent=2, ensure_ascii=False)

    print(f"\n{G}[✓] SAVED SUCCESSFULLY!{RST}")
    print(f"  {W}Total Extracted :{G} {copied} files{RST}")
    print(f"  {W}Save Location   :{C} {out_dir}{RST}")
    print(f"    ├── {Y}code_files/{RST}")
    print(f"    ├── {Y}asset_files/{RST}")
    print(f"    ├── {Y}models_files/{RST}")
    print(f"    └── {Y}api_files/api_and_summary.json{RST}")
    return out_dir


def live_app_review(report: dict):
    apk_path: Path = report["apk_path"]
    print(f"\n{C}═══ LIVE APP REVIEW INSPECTOR ═══{RST}")
    print(f"  {W}APK File      :{G} {apk_path.name}{RST}")
    print(f"  {W}File Size     :{Y} {apk_path.stat().st_size} bytes{RST}")
    print(f"  {W}Code Files    :{G} {len(report['code_files'])}{RST}")
    print(f"  {W}Asset Files   :{C} {len(report['asset_files'])}{RST}")
    print(f"  {W}Model Files   :{M} {len(report['model_files'])}{RST}")
    print(f"  {W}API Matches   :{Y} {len(report['api_entries'])} files{RST}")

    if report["api_entries"]:
        print(f"\n  {M}[Detected API Endpoints Preview]{RST}")
        for entry in report["api_entries"][:5]:
            for ep in entry["endpoints"][:3]:
                print(f"    • {ep}  {GR}({Path(entry['file']).name}){RST}")

    pkg_guess = input(f"\n  {W}Package name (optional, Enter to skip): {G}").strip()
    print(RST, end="")
    if pkg_guess:
        try:
            res = subprocess.run(
                ["monkey", "-p", pkg_guess, "-c", "android.intent.category.LAUNCHER", "1"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if res.returncode == 0:
                print(f"  {G}[+] Launch command sent for '{pkg_guess}'.{RST}")
            else:
                print(f"  {Y}[!] Launch unavailable in current shell context.{RST}")
        except Exception as e:
            print(f"  {R}[!] Review launch error: {e}{RST}")


def run_session(initial_target: str | None = None, custom_out: Path | None = None):
    while True:
        print_top_header()
        print_hacker_env("SCANNING_READY")

        if initial_target:
            raw_target = initial_target
            initial_target = None
            print(f"\n{G}operator@apk-catcher:~# {W}catch {raw_target}{RST}")
        else:
            raw_target = input(f"\n{G}operator@apk-catcher:~# {W}terger apk-> ").strip()
            print(RST, end="")

        apk_path = resolve_apk_path(raw_target)
        if not apk_path:
            print(f"\n{R}[-] APK '{raw_target}' not found in search paths.{RST}")
            retry = input(f"\n{Y}Press Enter to retry, or type 'exit' to quit: {W}").strip().lower()
            print(RST, end="")
            if retry == "exit":
                return
            continue

        print(f"\n{G}[+] Target Locked:{W} {apk_path}{RST}")
        print(f"{G}[*] Extracting & categorizing code, assets, models, and APIs...{RST}")

        try:
            report = analyze_apk(apk_path)
        except zipfile.BadZipFile:
            print(f"{R}[-] Invalid or corrupted APK/ZIP archive.{RST}")
            input(f"\n{GR}Press Enter to continue...{RST}")
            continue

        print_section("CODE FILES", G, report["code_files"])
        print_section("ASSET FILES", C, report["asset_files"])
        print_section("MODELS FILES", M, report["model_files"])
        print_api_section(report["api_entries"])

        print(f"\n{DG}{'─' * 62}{RST}")
        print(f"{W}want to save in phon  then click {G}1{RST}")
        print(f"{W}want to live app  review click {C}2{RST}")
        print(f"{W}want to exit and start new click {Y}3{RST}")

        action = input(f"\n{G}operator@apk-catcher:~/action# {W}").strip()
        print(RST, end="")

        if action == "1":
            save_full_dump(report, custom_out=custom_out)
            next_step = input(f"\n{C}Press Enter for next APK, or type 'exit' to quit: {W}").strip().lower()
            print(RST, end="")
            if next_step == "exit":
                return
        elif action == "2":
            live_app_review(report)
            input(f"\n{GR}Press Enter to return to menu...{RST}")
        elif action == "3":
            print(f"\n{Y}[*] Resetting environment for new target...{RST}")
            continue
        else:
            print(f"\n{R}[!] Invalid option (choose 1, 2, or 3).{RST}")
            input(f"\n{GR}Press Enter to continue...{RST}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="apk_file_catcher.py",
        description="Universal APK/archive inspector for code, assets, 3D models, and API endpoints.",
    )
    parser.add_argument("target", nargs="?", help="Target APK / XAPK / ZIP file name or path (e.g. app.apk)")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Custom output base directory")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args()


def main():
    args = parse_args()
    _ = tempfile.gettempdir()
    try:
        run_session(initial_target=args.target, custom_out=args.out)
    except KeyboardInterrupt:
        print(f"\n{R}[!] Session terminated.{RST}")


if __name__ == "__main__":
    main()
