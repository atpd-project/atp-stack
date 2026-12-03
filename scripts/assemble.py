#!/usr/bin/env python3
"""Verify release artifacts in manifest.json and assemble Android + VPS bundles."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_checksum_file(text: str, target_name: str) -> str:
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            filename = parts[-1].lstrip("*")
            if Path(filename).name == target_name:
                return digest
    raise RuntimeError(f"Checksum entry for {target_name} not found")


def download_with_fallback(
    repos: list[str],
    tag: str,
    filename: str,
    dest: Path,
) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    last_err: Exception | None = None
    for repo in repos:
        url = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "atp-stack-assembler/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
                shutil.copyfileobj(resp, out)
            return dest
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
    raise RuntimeError(f"Failed downloading {filename} ({tag}) from {repos}: {last_err}")


def fetch_verified_asset(
    component: dict[str, object],
    asset_key: str,
    cache_dir: Path,
    repo_override: str | None = None,
) -> Path:
    assets = component["assets"]
    assert isinstance(assets, dict)
    filename = str(assets[asset_key])
    tag = str(component["tag"])
    checksums_name = str(component["checksums"])

    repos: list[str] = []
    if repo_override:
        repos.append(repo_override)
    repos.append(str(component["repo"]))
    legacy = component.get("legacy_repo")
    if isinstance(legacy, str) and legacy and legacy not in repos:
        repos.append(legacy)

    asset_path = cache_dir / f"{tag}_{filename}"
    sums_path = cache_dir / f"{tag}_{filename}.{checksums_name}"
    download_with_fallback(repos, tag, checksums_name, sums_path)
    expected = parse_checksum_file(sums_path.read_text(encoding="utf-8"), filename)
    download_with_fallback(repos, tag, filename, asset_path)
    actual = sha256_file(asset_path)
    if actual != expected:
        raise RuntimeError(f"SHA256 mismatch for {filename}: expected {expected}, got {actual}")
    return asset_path


def extract_single_binary_from_tar(archive: Path, target_names: tuple[str, ...], dest: Path) -> Path:
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            if member.isfile() and Path(member.name).name in target_names:
                src = tf.extractfile(member)
                assert src is not None
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(src.read())
                os.chmod(dest, 0o755)
                return dest
    raise RuntimeError(f"None of {target_names} found in {archive}")


def extract_shoes_from_deb(deb_path: Path, dest: Path) -> Path:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        if shutil.which("dpkg-deb"):
            subprocess.run(["dpkg-deb", "-x", str(deb_path), str(tmp_dir)], check=True)
        else:
            subprocess.run(["ar", "x", str(deb_path)], cwd=tmp_dir, check=True)
            data_tar = next(tmp_dir.glob("data.tar.*"))
            subprocess.run(["tar", "-xf", str(data_tar), "-C", str(tmp_dir)], check=True)
        for candidate in tmp_dir.rglob("shoes"):
            if candidate.is_file():
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(candidate, dest)
                os.chmod(dest, 0o755)
                return dest
    raise RuntimeError(f"shoes binary not found inside {deb_path}")


def add_bytes_to_zip(zf: zipfile.ZipFile, arcname: str, data: bytes, executable: bool = False) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    mode = 0o755 if executable else 0o644
    zi.external_attr = (stat.S_IFREG | mode) << 16
    zf.writestr(zi, data)


def build_android_bundles(
    *,
    atpd_bin: Path,
    honk_bin: Path,
    atpd_tag: str,
    honk_tag: str,
    pair_dir: Path | None,
    out_dir: Path,
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    tgz_path = out_dir / f"atp-honk-{atpd_tag}+{honk_tag}-android-arm64.tar.gz"
    zip_path = out_dir / f"atp-honk-{atpd_tag}+{honk_tag}-ksu-module-arm64.zip"

    atp_conf = (
        (pair_dir / "client" / "atp.conf").read_text()
        if pair_dir and (pair_dir / "client" / "atp.conf").is_file()
        else 'CORE_TYPE="honk"\nCORE_USER_GROUP="root:net_admin"\nLOG_TIMESTAMP=1\nVPN_AUTO_MODE=1\n'
    )
    config_dae = (
        (pair_dir / "client" / "config.dae").read_text()
        if pair_dir and (pair_dir / "client" / "config.dae").is_file()
        else None
    )

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "atp"
        (stage / "bin").mkdir(parents=True)
        (stage / "run").mkdir(parents=True)
        shutil.copy2(atpd_bin, stage / "atpd")
        shutil.copy2(honk_bin, stage / "bin" / "honk-core")
        os.chmod(stage / "atpd", 0o755)
        os.chmod(stage / "bin" / "honk-core", 0o755)
        (stage / "atp.conf").write_text(atp_conf)
        if config_dae:
            (stage / "config.dae").write_text(config_dae)

        with tarfile.open(tgz_path, "w:gz") as tf:
            tf.add(stage, arcname="atp")

        module_prop = (
            f"id=atp-honk\n"
            f"name=ATP + honk Transparent Proxy\n"
            f"version={atpd_tag}+{honk_tag}\n"
            f"versionCode=1\n"
            f"author=atpd-project\n"
            f"description=atpd control plane supervising honk-core eBPF transparent proxy\n"
        ).encode()

        customize_sh = (
            "#!/system/bin/sh\n"
            "ATP_DIR=/data/adb/atp\n"
            "mkdir -p \"$ATP_DIR/bin\" \"$ATP_DIR/run\"\n"
            "cp -f \"$MODPATH/payload/atpd\" \"$ATP_DIR/atpd\"\n"
            "cp -f \"$MODPATH/payload/bin/honk-core\" \"$ATP_DIR/bin/honk-core\"\n"
            "[ -f \"$ATP_DIR/atp.conf\" ] || cp \"$MODPATH/payload/atp.conf\" \"$ATP_DIR/atp.conf\"\n"
            + (
                "[ -f \"$ATP_DIR/config.dae\" ] || cp \"$MODPATH/payload/config.dae\" \"$ATP_DIR/config.dae\"\n"
                if config_dae
                else ""
            )
            + "chmod 0755 \"$ATP_DIR/atpd\" \"$ATP_DIR/bin/honk-core\"\n"
            "chmod 0600 \"$ATP_DIR/atp.conf\"\n"
            "ui_print \"Installed atpd + honk-core into /data/adb/atp\"\n"
        ).encode()

        service_sh = (
            "#!/system/bin/sh\n"
            "ATP_DIR=/data/adb/atp\n"
            "while [ \"$(getprop sys.boot_completed)\" != \"1\" ]; do sleep 2; done\n"
            "[ -x \"$ATP_DIR/atpd\" ] && [ -x \"$ATP_DIR/bin/honk-core\" ] || exit 0\n"
            "[ -f \"$ATP_DIR/config.dae\" ] && \"$ATP_DIR/atpd\" start\n"
        ).encode()

        with zipfile.ZipFile(zip_path, "w") as zf:
            add_bytes_to_zip(zf, "module.prop", module_prop)
            add_bytes_to_zip(zf, "customize.sh", customize_sh, executable=True)
            add_bytes_to_zip(zf, "service.sh", service_sh, executable=True)
            add_bytes_to_zip(zf, "payload/atpd", (stage / "atpd").read_bytes(), executable=True)
            add_bytes_to_zip(zf, "payload/bin/honk-core", (stage / "bin" / "honk-core").read_bytes(), executable=True)
            add_bytes_to_zip(zf, "payload/atp.conf", atp_conf.encode())
            if config_dae:
                add_bytes_to_zip(zf, "payload/config.dae", config_dae.encode())

    return tgz_path, zip_path


def build_vps_bundle(
    *,
    shoes_bin: Path,
    shoes_tag: str,
    arch: str,
    pair_dir: Path | None,
    out_dir: Path,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    tgz_path = out_dir / f"shoes-vps-{shoes_tag}-linux-{arch}.tar.gz"
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "shoes-vps"
        stage.mkdir(parents=True)
        shutil.copy2(shoes_bin, stage / "shoes")
        os.chmod(stage / "shoes", 0o755)
        if pair_dir:
            for name in ("shoes.yaml", "shoes.service"):
                src = pair_dir / "server" / name
                if src.is_file():
                    shutil.copy2(src, stage / name)
        with tarfile.open(tgz_path, "w:gz") as tf:
            tf.add(stage, arcname="shoes-vps")
    return tgz_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Assemble verified atp-stack release bundles")
    parser.add_argument("--manifest", type=Path, default=ROOT_DIR / "manifest.json")
    parser.add_argument("--pair-dir", type=Path, default=None)
    parser.add_argument("--out-dir", type=Path, default=ROOT_DIR / "dist")
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64", help="VPS shoes deb arch")
    parser.add_argument("--atpd-bin", type=Path, default=None)
    parser.add_argument("--honk-bin", type=Path, default=None)
    parser.add_argument("--shoes-bin", type=Path, default=None)
    parser.add_argument("--atpd-repo", default=None)
    parser.add_argument("--honk-repo", default=None)
    parser.add_argument("--shoes-repo", default=None)
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    components = manifest["components"]

    artifacts: list[Path] = []
    with tempfile.TemporaryDirectory() as cache_tmp:
        cache = Path(cache_tmp)

        if args.atpd_bin:
            atpd_bin = args.atpd_bin
        else:
            atpd_arc = fetch_verified_asset(components["atpd"], "android-arm64", cache, args.atpd_repo)
            atpd_bin = extract_single_binary_from_tar(atpd_arc, ("atpd",), cache / "bin" / "atpd")

        if args.honk_bin:
            honk_bin = args.honk_bin
        else:
            honk_arc = fetch_verified_asset(components["honk"], "android-arm64", cache, args.honk_repo)
            honk_bin = extract_single_binary_from_tar(honk_arc, ("honk-core", "honk"), cache / "bin" / "honk-core")

        if args.shoes_bin:
            shoes_bin = args.shoes_bin
        else:
            shoes_deb = fetch_verified_asset(components["shoes"], f"linux-{args.arch}-deb", cache, args.shoes_repo)
            shoes_bin = extract_shoes_from_deb(shoes_deb, cache / "bin" / "shoes")

        android_tgz, android_zip = build_android_bundles(
            atpd_bin=atpd_bin,
            honk_bin=honk_bin,
            atpd_tag=components["atpd"]["tag"],
            honk_tag=components["honk"]["tag"],
            pair_dir=args.pair_dir,
            out_dir=args.out_dir,
        )
        vps_tgz = build_vps_bundle(
            shoes_bin=shoes_bin,
            shoes_tag=components["shoes"]["tag"],
            arch=args.arch,
            pair_dir=args.pair_dir,
            out_dir=args.out_dir,
        )
        artifacts.extend([android_tgz, android_zip, vps_tgz])

    sums_lines = [f"{sha256_file(p)}  {p.name}\n" for p in artifacts]
    (args.out_dir / "SHA256SUMS").write_text("".join(sums_lines), encoding="utf-8")
    for line in sums_lines:
        print(line.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
