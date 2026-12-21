//! Rust packaging automation for Ghosts-I2P:
//! - `package-arch` — CachyOS/Arch `.pkg.tar.zst`
//! - `package-deb`  — Debian/Ubuntu `.deb`
//! - `package-rpm`  — Fedora/RHEL/openSUSE `.rpm`
//! - `package-tar`  — distribution-neutral `.tar.gz`
//! - `package-apk`  — Alpine/musl `.apk` (for musl targets)
//! - `package-all`  — build all applicable formats for one or more targets
//!
//! No shell scripts are used. Arch uses `bsdtar`/`gzip`/`zstd`; Debian uses
//! GNU `tar`/`gzip`/`xz`/`md5sum` plus an in-process ar writer; RPM uses the
//! pure-Rust `rpm` builder; the generic tarball uses GNU `tar`/`gzip`; APK uses
//! an in-process deterministic PAX tar writer plus `gzip`. Every command accepts
//! repeatable `--target TRIPLE` for cross-built Linux targets.
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PKGNAME: &str = "ghosts-i2p";
const PKGDESC: &str = "Pure-Rust I2P router daemon and Slint desktop client";
const PACKAGER: &str = "Ghosts-I2P Developer <ghosts-i2p@localhost>";
const PKG_DESCRIPTION: &str = "Ghosts-I2P is an experimental pure-Rust I2P router daemon with a separate\nSlint desktop client. The daemon owns identities, sockets, routing and\ntimers; the UI communicates only over a same-user Unix control socket.\nNo anonymity protection is active in this experimental build.";
const ARCH_DEPENDS: &[&str] = &[
    "glibc",
    "gcc-libs",
    "fontconfig",
    "freetype2",
    "libpng",
    "zlib",
    "bzip2",
    "brotli",
    "expat",
    // Slint winit dynamically loads X11 or Wayland at runtime.
    "libx11",
    "libxcb",
    "libxkbcommon",
    "libxkbcommon-x11",
    "libxcursor",
    "libxi",
    "libxrender",
    "wayland",
    "libglvnd",
];
const DEB_DEPENDS_AFTER_LIBC: &str = "libgcc-s1, libfontconfig1, libfreetype6, libpng16-16t64 | libpng16-16, zlib1g, libbz2-1.0, libbrotli1, libexpat1, libx11-6, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libxcursor1, libxi6, libxrender1, libwayland-client0, libwayland-egl1, libegl1, libgl1, libglx0";
const RPM_REQUIRES: &[&str] = &[
    "libc.so.6()",
    "libm.so.6()",
    "libgcc_s.so.1()",
    "libfontconfig.so.1()",
    "libfreetype.so.6()",
    "libexpat.so.1()",
    "libpng16.so.16()",
    "libz.so.1()",
    "libbz2.so.1.0()",
    "libbrotlidec.so.1()",
    "libX11.so.6()",
    "libxcb.so.1()",
    "libxkbcommon.so.0()",
    "libxkbcommon-x11.so.0()",
    "libXcursor.so.1()",
    "libXi.so.6()",
    "libXrender.so.1()",
    "libwayland-client.so.0()",
    "libwayland-egl.so.1()",
    "libEGL.so.1()",
    "libGL.so.1()",
    "libGLX.so.0()",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TargetInfo {
    triple: &'static str,
    arch_pkg: &'static str,
    deb_arch: Option<&'static str>,
    rpm_arch: Option<&'static str>,
    apk_arch: Option<&'static str>,
    tar_arch: &'static str,
    musl: bool,
    is_64bit: bool,
}

const TARGETS: &[TargetInfo] = &[
    TargetInfo {
        triple: "x86_64-unknown-linux-gnu",
        arch_pkg: "x86_64",
        deb_arch: Some("amd64"),
        rpm_arch: Some("x86_64"),
        apk_arch: None,
        tar_arch: "x86_64",
        musl: false,
        is_64bit: true,
    },
    TargetInfo {
        triple: "x86_64-unknown-linux-musl",
        arch_pkg: "x86_64",
        deb_arch: None,
        rpm_arch: None,
        apk_arch: Some("x86_64"),
        tar_arch: "x86_64",
        musl: true,
        is_64bit: true,
    },
    TargetInfo {
        triple: "aarch64-unknown-linux-gnu",
        arch_pkg: "aarch64",
        deb_arch: Some("arm64"),
        rpm_arch: Some("aarch64"),
        apk_arch: None,
        tar_arch: "aarch64",
        musl: false,
        is_64bit: true,
    },
    TargetInfo {
        triple: "aarch64-unknown-linux-musl",
        arch_pkg: "aarch64",
        deb_arch: None,
        rpm_arch: None,
        apk_arch: Some("aarch64"),
        tar_arch: "aarch64",
        musl: true,
        is_64bit: true,
    },
    TargetInfo {
        triple: "riscv64gc-unknown-linux-gnu",
        arch_pkg: "riscv64",
        deb_arch: Some("riscv64"),
        rpm_arch: Some("riscv64"),
        apk_arch: None,
        tar_arch: "riscv64",
        musl: false,
        is_64bit: true,
    },
    TargetInfo {
        triple: "riscv64gc-unknown-linux-musl",
        arch_pkg: "riscv64",
        deb_arch: None,
        rpm_arch: None,
        apk_arch: Some("riscv64"),
        tar_arch: "riscv64",
        musl: true,
        is_64bit: true,
    },
    TargetInfo {
        triple: "armv7-unknown-linux-gnueabihf",
        arch_pkg: "armv7h",
        deb_arch: Some("armhf"),
        rpm_arch: Some("armv7hl"),
        apk_arch: None,
        tar_arch: "armv7",
        musl: false,
        is_64bit: false,
    },
    TargetInfo {
        triple: "i686-unknown-linux-gnu",
        arch_pkg: "i686",
        deb_arch: Some("i386"),
        rpm_arch: Some("i686"),
        apk_arch: None,
        tar_arch: "i686",
        musl: false,
        is_64bit: false,
    },
    TargetInfo {
        triple: "powerpc64le-unknown-linux-gnu",
        arch_pkg: "ppc64le",
        deb_arch: Some("ppc64el"),
        rpm_arch: Some("ppc64le"),
        apk_arch: None,
        tar_arch: "ppc64le",
        musl: false,
        is_64bit: true,
    },
    TargetInfo {
        triple: "s390x-unknown-linux-gnu",
        arch_pkg: "s390x",
        deb_arch: Some("s390x"),
        rpm_arch: Some("s390x"),
        apk_arch: None,
        tar_arch: "s390x",
        musl: false,
        is_64bit: true,
    },
    TargetInfo {
        triple: "loongarch64-unknown-linux-gnu",
        arch_pkg: "loong64",
        deb_arch: Some("loong64"),
        rpm_arch: Some("loongarch64"),
        apk_arch: None,
        tar_arch: "loong64",
        musl: false,
        is_64bit: true,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageCommand {
    Arch,
    Deb,
    Rpm,
    Tar,
    Apk,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    command: PackageCommand,
    skip_build: bool,
    pkgrel: u32,
    output_dir: PathBuf,
    targets: Vec<String>,
}

fn usage() -> &'static str {
    "usage: cargo run --release -p xtask -- <package-arch|package-deb|package-rpm|package-tar|package-apk|package-all> [--target TRIPLE]... [--skip-build] [--pkgrel N] [--out DIR]\n"
}

fn parse_options(args: &[String], root: &Path) -> Result<Options, String> {
    let mut options = Options {
        command: PackageCommand::Arch,
        skip_build: false,
        pkgrel: 1,
        output_dir: root.join("target/package"),
        targets: Vec::new(),
    };
    let Some((command, rest)) = args.split_first() else {
        return Err(usage().trim().to_owned());
    };
    options.command = match command.as_str() {
        "package-arch" => PackageCommand::Arch,
        "package-deb" => PackageCommand::Deb,
        "package-rpm" => PackageCommand::Rpm,
        "package-tar" => PackageCommand::Tar,
        "package-apk" => PackageCommand::Apk,
        "package-all" => PackageCommand::All,
        _ => return Err(format!("unknown xtask command: {command}\n{}", usage())),
    };
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--skip-build" => options.skip_build = true,
            "--pkgrel" => {
                index += 1;
                let value = rest.get(index).ok_or("--pkgrel requires a value")?;
                options.pkgrel = value
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or("invalid --pkgrel")?;
            }
            "--out" => {
                index += 1;
                let value = rest.get(index).ok_or("--out requires a directory")?;
                options.output_dir = PathBuf::from(value);
            }
            "--target" => {
                index += 1;
                let value = rest.get(index).ok_or("--target requires a target triple")?;
                target_info(value)?;
                options.targets.push(value.clone());
            }
            other => return Err(format!("unknown package option: {other}")),
        }
        index += 1;
    }
    if options.command != PackageCommand::All && options.targets.len() > 1 {
        return Err("multiple --target values require package-all".to_owned());
    }
    Ok(options)
}

fn raw_version(root: &Path) -> Result<String, String> {
    let text = fs::read_to_string(root.join("Cargo.toml")).map_err(|error| error.to_string())?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("version = \"") {
            let value = value.split('"').next().ok_or("missing version")?;
            return Ok(value.to_owned());
        }
    }
    Err("workspace version not found".to_owned())
}

fn version_parts(version: &str) -> Option<Vec<u32>> {
    let mut parts = Vec::new();
    for part in version.split('.') {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        parts.push(part.parse::<u32>().ok()?);
    }
    if parts.is_empty() { None } else { Some(parts) }
}

fn max_glibc_symbol(data: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"GLIBC_";
    let mut best: Option<(Vec<u32>, String)> = None;
    let mut index = 0usize;
    while index + PREFIX.len() < data.len() {
        if &data[index..index + PREFIX.len()] == PREFIX {
            let start = index + PREFIX.len();
            let mut end = start;
            while end < data.len()
                && (data[end].is_ascii_digit() || data[end] == b'.')
                && end - start < 32
            {
                end += 1;
            }
            if let Ok(text) = std::str::from_utf8(&data[start..end])
                && let Some(parts) = version_parts(text)
                && best.as_ref().is_none_or(|(current, _)| parts > *current)
            {
                best = Some((parts, text.to_owned()));
            }
        }
        index += 1;
    }
    best.map(|(_, text)| text)
}

fn detect_glibc_requirement(bin_dir: &Path) -> Result<Option<String>, String> {
    let mut best: Option<(Vec<u32>, String)> = None;
    for binary in [bin_dir.join("ghosts-i2p"), bin_dir.join("ghosts-i2p-ui")] {
        let bytes = fs::read(&binary).map_err(|error| error.to_string())?;
        if let Some(version) = max_glibc_symbol(&bytes)
            && let Some(parts) = version_parts(&version)
            && best.as_ref().is_none_or(|(current, _)| parts > *current)
        {
            best = Some((parts, version));
        }
    }
    Ok(best.map(|(_, version)| version))
}

fn normalize_version(version: &str) -> String {
    version
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '+') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn package_version(root: &Path) -> Result<String, String> {
    Ok(normalize_version(&raw_version(root)?))
}

fn target_info(triple: &str) -> Result<TargetInfo, String> {
    TARGETS
        .iter()
        .copied()
        .find(|info| info.triple == triple)
        .ok_or_else(|| {
            format!(
                "unsupported target {triple}; supported: {}",
                TARGETS
                    .iter()
                    .map(|info| info.triple)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

fn native_target_name() -> Result<&'static str, String> {
    let arch = std::env::consts::ARCH;
    let musl = cfg!(target_env = "musl");
    match (arch, musl) {
        ("x86_64", false) => Ok("x86_64-unknown-linux-gnu"),
        ("x86_64", true) => Ok("x86_64-unknown-linux-musl"),
        ("aarch64", false) => Ok("aarch64-unknown-linux-gnu"),
        ("aarch64", true) => Ok("aarch64-unknown-linux-musl"),
        ("riscv64", false) => Ok("riscv64gc-unknown-linux-gnu"),
        ("riscv64", true) => Ok("riscv64gc-unknown-linux-musl"),
        ("arm", false) => Ok("armv7-unknown-linux-gnueabihf"),
        ("x86", false) => Ok("i686-unknown-linux-gnu"),
        ("powerpc64", false) => Ok("powerpc64le-unknown-linux-gnu"),
        ("s390x", false) => Ok("s390x-unknown-linux-gnu"),
        ("loongarch64", false) => Ok("loongarch64-unknown-linux-gnu"),
        _ => Err(format!("unsupported native package architecture: {arch}")),
    }
}

fn selected_targets(options: &Options) -> Result<Vec<(Option<&str>, TargetInfo)>, String> {
    if options.targets.is_empty() {
        let native = native_target_name()?;
        Ok(vec![(None, target_info(native)?)])
    } else {
        options
            .targets
            .iter()
            .map(|target| Ok((Some(target.as_str()), target_info(target)?)))
            .collect()
    }
}

fn binary_dir(root: &Path, target: Option<&str>) -> PathBuf {
    match target {
        Some(triple) => root.join("target").join(triple).join("release"),
        None => root.join("target/release"),
    }
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::write(path, bytes).map_err(|error| error.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| error.to_string())
}

fn reset_dir(path: &Path) -> Result<(), String> {
    if path.exists() {
        fs::remove_dir_all(path).map_err(|error| error.to_string())?;
    }
    fs::create_dir_all(path).map_err(|error| error.to_string())
}

fn collect_paths(root: &Path, relative: &Path, output: &mut Vec<String>) -> Result<(), String> {
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    output.push(relative.to_string_lossy().into_owned());
    if metadata.is_dir() {
        let mut entries = fs::read_dir(&path)
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            collect_paths(root, &relative.join(entry.file_name()), output)?;
        }
    }
    Ok(())
}

fn run_with_input(
    program: &str,
    args: &[&str],
    directory: &Path,
    input: &[u8],
) -> Result<Vec<u8>, String> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("{program} stdin unavailable"))?;
    // Feed stdin on a scoped writer thread while `wait_with_output` drains
    // stdout concurrently; otherwise large tar/xz streams deadlock on full pipes.
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let result = stdin.write_all(input).map_err(|error| error.to_string());
            drop(stdin);
            result
        });
        let output = child
            .wait_with_output()
            .map_err(|error| error.to_string())?;
        writer
            .join()
            .map_err(|_| format!("{program} stdin writer panicked"))??;
        if !output.status.success() {
            return Err(format!("{program} failed: {}", output.status));
        }
        Ok(output.stdout)
    })
}

fn build_epoch() -> Result<u64, String> {
    if let Some(value) = std::env::var_os("SOURCE_DATE_EPOCH") {
        let text = value.to_str().ok_or("invalid SOURCE_DATE_EPOCH")?;
        return text
            .parse::<u64>()
            .map_err(|_| "invalid SOURCE_DATE_EPOCH".to_owned());
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| error.to_string())
}

fn normalize_times(root: &Path, paths: &[String], build_time: SystemTime) -> Result<(), String> {
    for relative in paths {
        let file = fs::File::open(root.join(relative)).map_err(|error| error.to_string())?;
        file.set_times(
            fs::FileTimes::new()
                .set_accessed(build_time)
                .set_modified(build_time),
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn write_list(paths: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for path in paths {
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
    }
    bytes
}

fn build_release(root: &Path, skip_build: bool, target: Option<&str>) -> Result<(), String> {
    if !skip_build {
        let mut command = Command::new("cargo");
        command.args(["build", "--locked", "--offline", "--release", "--workspace"]);
        if let Some(target) = target {
            command.args(["--target", target]);
        }
        let status = command
            .current_dir(root)
            .status()
            .map_err(|error| format!("cannot run cargo: {error}"))?;
        if !status.success() {
            return Err("cargo build failed".to_owned());
        }
    }
    let bin_dir = binary_dir(root, target);
    for binary in [bin_dir.join("ghosts-i2p"), bin_dir.join("ghosts-i2p-ui")] {
        if !binary.is_file() {
            return Err(format!("missing release binary {}", binary.display()));
        }
    }
    Ok(())
}

/// Stage the common package payload under `staging/usr/...`.
fn stage_payload(root: &Path, staging: &Path, bin_dir: &Path) -> Result<(), String> {
    reset_dir(staging)?;
    for (relative, source, mode) in [
        ("usr/bin/ghosts-i2p", bin_dir.join("ghosts-i2p"), 0o755),
        (
            "usr/bin/ghosts-i2p-ui",
            bin_dir.join("ghosts-i2p-ui"),
            0o755,
        ),
        (
            "usr/share/applications/ghosts-i2p-ui.desktop",
            root.join("contrib/ghosts-i2p-ui.desktop"),
            0o644,
        ),
        (
            "usr/lib/systemd/user/ghosts-i2p.service",
            root.join("contrib/ghosts-i2p-package.service"),
            0o644,
        ),
        (
            "usr/share/icons/hicolor/scalable/apps/ghosts-i2p.svg",
            root.join("ui/tray-icon.svg"),
            0o644,
        ),
        (
            "usr/share/icons/hicolor/128x128/apps/ghosts-i2p.png",
            root.join("ui/tray-icon.png"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts-i2p/README.md",
            root.join("README.md"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts-i2p/PACKAGING.md",
            root.join("docs/PACKAGING.md"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts-i2p/LICENSE",
            root.join("LICENSE"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts-i2p/NOTICE.md",
            root.join("NOTICE.md"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts-i2p/THIRD_PARTY_LICENSES.md",
            root.join("THIRD_PARTY_LICENSES.md"),
            0o644,
        ),
    ] {
        write_file(
            &staging.join(relative),
            &fs::read(&source).map_err(|error| error.to_string())?,
            mode,
        )?;
    }
    let cert_dir = root.join("contrib/certificates/reseed");
    let mut certs = fs::read_dir(&cert_dir)
        .map_err(|error| error.to_string())?
        .map(|entry| {
            entry
                .map(|entry| entry.path())
                .map_err(|error| error.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    certs.sort();
    for cert in certs {
        if cert.extension().and_then(|value| value.to_str()) != Some("crt") {
            continue;
        }
        let name = cert
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or("invalid reseed certificate filename")?;
        write_file(
            &staging
                .join("usr/share/ghosts-i2p/certificates/reseed")
                .join(name),
            &fs::read(&cert).map_err(|error| error.to_string())?,
            0o644,
        )?;
    }
    Ok(())
}

fn package_arch(
    root: &Path,
    options: &Options,
    target: Option<&str>,
    info: TargetInfo,
) -> Result<PathBuf, String> {
    if info.musl {
        return Err("Arch packages require a glibc target".to_owned());
    }
    build_release(root, options.skip_build, target)?;
    let arch = info.arch_pkg;
    let bin_dir = binary_dir(root, target);
    let version = package_version(root)?;
    let full_version = format!("{version}-{}", options.pkgrel);
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-i2p-root-arch");
    stage_payload(root, &staging, &bin_dir)?;

    let mut size = 0u64;
    let mut all_paths = Vec::new();
    collect_paths(&staging, Path::new("usr"), &mut all_paths)?;
    for relative in &all_paths {
        let metadata =
            fs::symlink_metadata(staging.join(relative)).map_err(|error| error.to_string())?;
        if metadata.is_file() {
            size = size.saturating_add(metadata.len());
        }
    }
    let build_date = build_epoch()?;
    let build_time = UNIX_EPOCH + Duration::from_secs(build_date);
    let mut pkginfo = String::new();
    pkginfo.push_str("# Generated by Ghosts-I2P xtask\n");
    pkginfo.push_str(&format!("pkgname = {PKGNAME}\n"));
    pkginfo.push_str(&format!("pkgbase = {PKGNAME}\n"));
    pkginfo.push_str("xdata = pkgtype=pkg\n");
    pkginfo.push_str(&format!("pkgver = {full_version}\n"));
    pkginfo.push_str(&format!("pkgdesc = {PKGDESC}\n"));
    pkginfo.push_str(&format!("builddate = {build_date}\n"));
    pkginfo.push_str(&format!("packager = {PACKAGER}\n"));
    pkginfo.push_str(&format!("size = {size}\n"));
    pkginfo.push_str(&format!("arch = {arch}\n"));
    pkginfo.push_str("license = MIT\n");
    for depend in ARCH_DEPENDS {
        pkginfo.push_str(&format!("depend = {depend}\n"));
    }
    write_file(&staging.join(".PKGINFO"), pkginfo.as_bytes(), 0o644)?;
    all_paths.insert(0, ".PKGINFO".to_owned());
    normalize_times(&staging, &all_paths, build_time)?;

    // Generate gzip-compressed .MTREE like makepkg, with root numeric ownership.
    let list = write_list(&all_paths);
    let mtree = run_with_input(
        "bsdtar",
        &[
            "-cnf",
            "-",
            "--format=mtree",
            "--options=!all,use-set,type,uid,gid,mode,time,size,sha256,link",
            "--owner=0",
            "--group=0",
            "--null",
            "--files-from",
            "-",
            "--exclude",
            ".MTREE",
        ],
        &staging,
        &list,
    )?;
    let compressed_mtree = run_with_input("gzip", &["-c", "-f", "-n"], &staging, &mtree)?;
    let mtree_path = staging.join(".MTREE");
    write_file(&mtree_path, &compressed_mtree, 0o644)?;
    fs::File::open(&mtree_path)
        .and_then(|file| file.set_times(fs::FileTimes::new().set_modified(build_time)))
        .map_err(|error| error.to_string())?;
    let mut package_paths = all_paths;
    package_paths.push(".MTREE".to_owned());
    let tar_path = package_dir.join("ghosts-i2p.pkg.tar");
    let status = Command::new("bsdtar")
        .args([
            "--no-fflags",
            "--no-read-sparse",
            "--owner=root",
            "--group=root",
            "-cnf",
            tar_path.to_str().ok_or("non-UTF8 package path")?,
            "--null",
            "--files-from",
            "-",
        ])
        .current_dir(&staging)
        .stdin(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| format!("cannot run bsdtar: {error}"))?;
    let mut child = status;
    child
        .stdin
        .take()
        .ok_or("bsdtar stdin unavailable")?
        .write_all(&write_list(&package_paths))
        .map_err(|error| error.to_string())?;
    let status = child.wait().map_err(|error| error.to_string())?;
    if !status.success() {
        return Err("bsdtar package creation failed".to_owned());
    }
    let output = options
        .output_dir
        .join(format!("{PKGNAME}-{full_version}-{arch}.pkg.tar.zst"));
    let status = Command::new("zstd")
        .args(["-q", "-f", "-19"])
        .arg(&tar_path)
        .arg("-o")
        .arg(&output)
        .status()
        .map_err(|error| format!("cannot run zstd: {error}"))?;
    let _ = fs::remove_file(&tar_path);
    if !status.success() {
        return Err("zstd compression failed".to_owned());
    }
    Ok(output)
}

fn append_ar_member(out: &mut Vec<u8>, name: &str, mtime: u64, data: &[u8]) -> Result<(), String> {
    if name.is_empty() || name.len() > 16 || name.contains(['/', '\n']) {
        return Err(format!("invalid ar member name: {name}"));
    }
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        name,
        mtime,
        0,
        0,
        "100644",
        data.len()
    );
    if header.len() != 60 {
        return Err("invalid ar header length".to_owned());
    }
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    Ok(())
}

fn deb_md5sum(path: &Path, root: &Path, relative: &str) -> Result<String, String> {
    let output = run_with_input("md5sum", &[relative], root, &[])?;
    let text = String::from_utf8(output).map_err(|_| "md5sum produced non-UTF-8 output")?;
    let hash = text
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("missing md5sum for {}", path.display()))?;
    if hash.len() != 32 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("invalid md5sum for {}", path.display()));
    }
    Ok(hash.to_ascii_lowercase())
}

fn package_deb(
    root: &Path,
    options: &Options,
    target: Option<&str>,
    info: TargetInfo,
) -> Result<PathBuf, String> {
    if info.musl {
        return Err("Debian packages require a glibc target".to_owned());
    }
    build_release(root, options.skip_build, target)?;
    let raw = raw_version(root)?;
    let version = format!("{raw}-{}", options.pkgrel);
    let arch = info
        .deb_arch
        .ok_or("target has no Debian architecture mapping")?;
    let bin_dir = binary_dir(root, target);
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-i2p-root-deb");
    stage_payload(root, &staging, &bin_dir)?;
    let build_date = build_epoch()?;
    let build_time = UNIX_EPOCH + Duration::from_secs(build_date);
    let mut paths = Vec::new();
    collect_paths(&staging, Path::new("usr"), &mut paths)?;
    normalize_times(&staging, &paths, build_time)?;

    let mut installed_bytes = 0u64;
    let mut md5sums = String::new();
    for relative in &paths {
        let metadata =
            fs::symlink_metadata(staging.join(relative)).map_err(|error| error.to_string())?;
        if !metadata.is_file() {
            continue;
        }
        installed_bytes = installed_bytes.saturating_add(metadata.len());
        let hash = deb_md5sum(&staging.join(relative), &staging, relative)?;
        md5sums.push_str(&format!("{hash}  {relative}\n"));
    }
    let installed_kib = installed_bytes.div_ceil(1024);
    let control_dir = package_dir.join("ghosts-i2p-deb-control");
    reset_dir(&control_dir)?;
    let libc_dep = match detect_glibc_requirement(&bin_dir)? {
        Some(version) => format!("libc6 (>= {version})"),
        None => "libc6".to_owned(),
    };
    let control = format!(
        "Package: {PKGNAME}\nVersion: {version}\nSection: net\nPriority: optional\nArchitecture: {arch}\nMaintainer: {PACKAGER}\nInstalled-Size: {installed_kib}\nDepends: {libc_dep}, {DEB_DEPENDS_AFTER_LIBC}\nDescription: {PKGDESC}\n Ghosts-I2P is an experimental pure-Rust I2P router with a separate Slint\n desktop client. The daemon owns identities, sockets, routing and timers;\n the UI communicates only over a same-user Unix control socket.\n .\n No anonymity protection is active in this experimental build.\n"
    );
    write_file(&control_dir.join("control"), control.as_bytes(), 0o644)?;
    write_file(&control_dir.join("md5sums"), md5sums.as_bytes(), 0o644)?;

    let mtime = format!("--mtime=@{build_date}");
    let control_tar = run_with_input(
        "tar",
        &[
            "--sort=name",
            &mtime,
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--format=gnu",
            "-cf",
            "-",
            ".",
        ],
        &control_dir,
        &[],
    )?;
    let control_gz = run_with_input("gzip", &["-c", "-n"], &control_dir, &control_tar)?;
    let data_tar = run_with_input(
        "tar",
        &[
            "--sort=name",
            &mtime,
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--format=gnu",
            "-cf",
            "-",
            ".",
        ],
        &staging,
        &[],
    )?;
    let data_xz = run_with_input("xz", &["-c", "-6", "-T1"], &staging, &data_tar)?;
    let mut deb = Vec::new();
    deb.extend_from_slice(b"!<arch>\n");
    append_ar_member(&mut deb, "debian-binary", build_date, b"2.0\n")?;
    append_ar_member(&mut deb, "control.tar.gz", build_date, &control_gz)?;
    append_ar_member(&mut deb, "data.tar.xz", build_date, &data_xz)?;
    let output = options
        .output_dir
        .join(format!("{PKGNAME}_{version}_{arch}.deb"));
    fs::write(&output, deb).map_err(|error| error.to_string())?;
    Ok(output)
}

fn package_rpm(
    root: &Path,
    options: &Options,
    target: Option<&str>,
    info: TargetInfo,
) -> Result<PathBuf, String> {
    if info.musl {
        return Err("RPM packages require a glibc target".to_owned());
    }
    build_release(root, options.skip_build, target)?;
    let arch = info
        .rpm_arch
        .ok_or("target has no RPM architecture mapping")?;
    let bin_dir = binary_dir(root, target);
    let version = package_version(root)?;
    let release = options.pkgrel.to_string();
    let build_date = build_epoch()?;
    let rpm_build_date = u32::try_from(build_date)
        .map_err(|_| "SOURCE_DATE_EPOCH exceeds RPM timestamp range".to_owned())?;
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-i2p-root-rpm");
    stage_payload(root, &staging, &bin_dir)?;
    let mut paths = Vec::new();
    collect_paths(&staging, Path::new("usr"), &mut paths)?;

    let config = rpm::BuildConfig::v4()
        .compression(rpm::CompressionType::Gzip)
        .source_date(rpm_build_date);
    let mut builder = rpm::PackageBuilder::new(PKGNAME, &version, "MIT", arch, PKGDESC)
        .using_config(config)
        .release(&release)
        .description(PKG_DESCRIPTION)
        .packager(PACKAGER)
        .group("Applications/Internet")
        .build_host("ghosts-i2p.local")
        .default_file_attrs(Some(0o644), Some("root".into()), Some("root".into()))
        .default_dir_attrs(Some(0o755), Some("root".into()), Some("root".into()));
    let bit_suffix = if info.is_64bit { "(64bit)" } else { "" };
    for require in RPM_REQUIRES {
        let requirement = format!("{require}{bit_suffix}");
        builder = builder.requires(rpm::Dependency::any(requirement));
    }
    if let Some(glibc) = detect_glibc_requirement(&bin_dir)? {
        builder = builder.requires(rpm::Dependency::greater_eq("glibc", glibc));
    }
    builder = builder
        .with_dir_entry(rpm::FileOptions::dir("/usr/share/doc/ghosts-i2p"))
        .map_err(|error| format!("rpm directory entry failed: {error}"))?;
    let mut file_count = 0usize;
    for relative in &paths {
        let metadata =
            fs::symlink_metadata(staging.join(relative)).map_err(|error| error.to_string())?;
        if !metadata.is_file() {
            continue;
        }
        let mode = if metadata.permissions().mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        };
        builder = builder
            .with_file(
                staging.join(relative),
                rpm::FileOptions::new(format!("/{relative}")).permissions(mode),
            )
            .map_err(|error| format!("rpm add {relative} failed: {error}"))?;
        file_count += 1;
    }
    let package = builder
        .build()
        .map_err(|error| format!("rpm build failed: {error}"))?;
    let output = options
        .output_dir
        .join(format!("{PKGNAME}-{version}-{release}.{arch}.rpm"));
    package
        .write_to(&output)
        .map_err(|error| format!("rpm write failed: {error}"))?;
    validate_generated_rpm(&output, &version, &release, arch, file_count)?;
    Ok(output)
}

fn validate_generated_rpm(
    path: &Path,
    version: &str,
    release: &str,
    arch: &str,
    expected_files: usize,
) -> Result<(), String> {
    let package = rpm::Package::open(path)
        .map_err(|error| format!("generated RPM failed to parse: {error}"))?;
    let metadata = &package.metadata;
    if metadata.get_name().map_err(|error| error.to_string())? != PKGNAME
        || metadata.get_version().map_err(|error| error.to_string())? != version
        || metadata.get_release().map_err(|error| error.to_string())? != release
        || metadata.get_arch().map_err(|error| error.to_string())? != arch
    {
        return Err("generated RPM metadata mismatch".to_owned());
    }
    let mut files = 0usize;
    for entry in package
        .files()
        .map_err(|error| format!("generated RPM payload failed to open: {error}"))?
    {
        entry.map_err(|error| format!("generated RPM payload entry failed: {error}"))?;
        files += 1;
    }
    if files < expected_files {
        return Err(format!(
            "generated RPM payload has {files} files, expected at least {expected_files}"
        ));
    }
    Ok(())
}

fn package_tar(
    root: &Path,
    options: &Options,
    target: Option<&str>,
    info: TargetInfo,
) -> Result<PathBuf, String> {
    build_release(root, options.skip_build, target)?;
    let raw = raw_version(root)?;
    let arch = info.tar_arch;
    let bin_dir = binary_dir(root, target);
    let build_date = build_epoch()?;
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let bundle = package_dir.join("ghosts-i2p-tar");
    reset_dir(&bundle)?;
    let libc_suffix = if info.musl { "-musl" } else { "" };
    let top_name = format!("{PKGNAME}-{raw}-linux-{arch}{libc_suffix}");
    let top = bundle.join(&top_name);
    stage_payload(root, &top, &bin_dir)?;
    // Make the extracted tarball friendlier: bin/, share/ at the top level.
    fs::rename(top.join("usr/bin"), top.join("bin")).map_err(|error| error.to_string())?;
    fs::rename(top.join("usr/share"), top.join("share")).map_err(|error| error.to_string())?;
    // The packaged systemd unit is for distro `/usr` installs; the tarball uses
    // `ghosts-i2p --install-user` to generate a unit pointing at the extracted path.
    let packaged_lib = top.join("usr/lib");
    if packaged_lib.exists() {
        fs::remove_dir_all(&packaged_lib).map_err(|error| error.to_string())?;
    }
    fs::remove_dir(top.join("usr")).map_err(|error| error.to_string())?;
    fs::copy(root.join("README.md"), top.join("README.md")).map_err(|error| error.to_string())?;
    fs::copy(root.join("LICENSE"), top.join("LICENSE")).map_err(|error| error.to_string())?;
    fs::copy(
        root.join("THIRD_PARTY_LICENSES.md"),
        top.join("THIRD_PARTY_LICENSES.md"),
    )
    .map_err(|error| error.to_string())?;
    let mtime = format!("--mtime=@{build_date}");
    let tar = run_with_input(
        "tar",
        &[
            "--sort=name",
            &mtime,
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--format=gnu",
            "-cf",
            "-",
            &top_name,
        ],
        &bundle,
        &[],
    )?;
    let compressed = run_with_input("gzip", &["-c", "-n"], &bundle, &tar)?;
    let output = options
        .output_dir
        .join(format!("{PKGNAME}-{raw}-linux-{arch}{libc_suffix}.tar.gz"));
    fs::write(&output, compressed).map_err(|error| error.to_string())?;
    Ok(output)
}

fn apk_version(raw: &str, pkgrel: u32) -> String {
    let mut base: String = raw
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '.' {
                character
            } else {
                '_'
            }
        })
        .collect();
    if let Some(prefix) = base.strip_suffix("_dev") {
        base = format!("{prefix}_pre");
    }
    format!("{base}-r{pkgrel}")
}

fn apk_pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    loop {
        let digits = length.to_string().len();
        if digits + body.len() == length {
            break;
        }
        length = digits + body.len();
    }
    format!("{length}{body}").into_bytes()
}

fn apk_tar_header(
    name: &str,
    size: usize,
    mode: u32,
    mtime: u64,
    typeflag: u8,
    linkname: &str,
) -> Result<[u8; 512], String> {
    if name.is_empty()
        || name.len() > 100
        || !name.is_ascii()
        || linkname.len() > 100
        || !linkname.is_ascii()
        || u64::try_from(size).map_or(true, |size| size > 0o77777777777)
    {
        return Err("APK tar field out of range".to_owned());
    }
    fn field(
        header: &mut [u8; 512],
        offset: usize,
        length: usize,
        value: &[u8],
    ) -> Result<(), String> {
        if value.len() > length {
            return Err("APK tar field overflow".to_owned());
        }
        header[offset..offset + value.len()].copy_from_slice(value);
        Ok(())
    }
    let mut header = [0u8; 512];
    field(&mut header, 0, 100, name.as_bytes())?;
    field(&mut header, 100, 8, format!("{mode:07o}\0").as_bytes())?;
    field(&mut header, 108, 8, b"0000000\0")?;
    field(&mut header, 116, 8, b"0000000\0")?;
    field(&mut header, 124, 12, format!("{size:011o}\0").as_bytes())?;
    field(&mut header, 136, 12, format!("{mtime:011o}\0").as_bytes())?;
    field(&mut header, 148, 8, b"        ")?;
    field(&mut header, 156, 1, &[typeflag])?;
    field(&mut header, 157, 100, linkname.as_bytes())?;
    field(&mut header, 257, 6, b"ustar\0")?;
    field(&mut header, 263, 2, b"00")?;
    field(&mut header, 265, 32, b"root")?;
    field(&mut header, 297, 32, b"root")?;
    field(&mut header, 329, 8, b"0000000\0")?;
    field(&mut header, 337, 8, b"0000000\0")?;
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let checksum = format!("{checksum:06o}\0 ");
    field(&mut header, 148, 8, checksum.as_bytes())?;
    Ok(header)
}

fn apk_tar_pad(out: &mut Vec<u8>) {
    let padding = (512 - (out.len() % 512)) % 512;
    out.resize(out.len() + padding, 0);
}

struct ApkMember<'a> {
    mode: u32,
    mtime: u64,
    typeflag: u8,
    linkname: &'a str,
    checksum: Option<&'a str>,
}

fn apk_tar_member(
    out: &mut Vec<u8>,
    name: &str,
    data: &[u8],
    member: ApkMember<'_>,
) -> Result<(), String> {
    let mut pax = apk_pax_record("ctime", "0");
    pax.extend_from_slice(&apk_pax_record("atime", "0"));
    if let Some(checksum) = member.checksum {
        pax.extend_from_slice(&apk_pax_record("APK-TOOLS.checksum.SHA1", checksum));
    }
    let pax_name = format!("./PaxHeaders/{name}");
    out.extend_from_slice(&apk_tar_header(&pax_name, pax.len(), 0o644, 0, b'x', "")?);
    out.extend_from_slice(&pax);
    apk_tar_pad(out);
    out.extend_from_slice(&apk_tar_header(
        name,
        data.len(),
        member.mode,
        member.mtime,
        member.typeflag,
        member.linkname,
    )?);
    out.extend_from_slice(data);
    apk_tar_pad(out);
    Ok(())
}

fn apk_file_checksum(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha1::digest(data);
    let mut out = String::with_capacity(40);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn apk_gzip(staging: &Path, tar: &[u8]) -> Result<Vec<u8>, String> {
    run_with_input("gzip", &["-c", "-n", "-f"], staging, tar)
}

fn package_apk(
    root: &Path,
    options: &Options,
    target: Option<&str>,
    info: TargetInfo,
) -> Result<PathBuf, String> {
    if !info.musl {
        return Err(
            "APK packages require a musl target (for example x86_64-unknown-linux-musl)".to_owned(),
        );
    }
    let arch = info
        .apk_arch
        .ok_or("target has no Alpine/APK architecture mapping")?;
    build_release(root, options.skip_build, target)?;
    let raw = raw_version(root)?;
    let pkgver = apk_version(&raw, options.pkgrel);
    let build_date = build_epoch()?;
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-i2p-root-apk");
    let bin_dir = binary_dir(root, target);
    stage_payload(root, &staging, &bin_dir)?;
    let mut paths = Vec::new();
    collect_paths(&staging, Path::new("usr"), &mut paths)?;

    let mut data_tar = Vec::new();
    let mut installed_size = 0u64;
    for relative in &paths {
        let path = staging.join(relative);
        let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
        let mode = if metadata.is_dir() {
            (metadata.permissions().mode() & 0o777).max(0o755)
        } else if metadata.permissions().mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        };
        if metadata.is_dir() {
            apk_tar_member(
                &mut data_tar,
                relative,
                &[],
                ApkMember {
                    mode,
                    mtime: build_date,
                    typeflag: b'5',
                    linkname: "",
                    checksum: None,
                },
            )?;
        } else if metadata.file_type().is_symlink() {
            let target = fs::read_link(&path).map_err(|error| error.to_string())?;
            let target = target.to_str().ok_or("non-UTF8 symlink target")?;
            apk_tar_member(
                &mut data_tar,
                relative,
                &[],
                ApkMember {
                    mode,
                    mtime: build_date,
                    typeflag: b'2',
                    linkname: target,
                    checksum: None,
                },
            )?;
        } else if metadata.is_file() {
            let data = fs::read(&path).map_err(|error| error.to_string())?;
            installed_size = installed_size.saturating_add(data.len() as u64);
            apk_tar_member(
                &mut data_tar,
                relative,
                &data,
                ApkMember {
                    mode,
                    mtime: build_date,
                    typeflag: b'0',
                    linkname: "",
                    checksum: Some(&apk_file_checksum(&data)),
                },
            )?;
        } else {
            return Err(format!("unsupported payload entry {relative}"));
        }
    }
    let data_gz = apk_gzip(&staging, &data_tar)?;
    let datahash = sha256_hex(&data_gz);
    let pkginfo = format!(
        "# Generated by Ghosts-I2P xtask\npkgname = {PKGNAME}\npkgver = {pkgver}\npkgdesc = {PKGDESC}\nurl = https://github.com/the-architect-2030/ghosts-i2p\nbuilddate = {build_date}\npackager = {PACKAGER}\nsize = {installed_size}\narch = {arch}\norigin = ghosts-i2p\nmaintainer = Ghosts-I2P Developer <ghosts-i2p@localhost>\nlicense = MIT\ndatahash = {datahash}\n"
    );
    let mut control_tar = Vec::new();
    apk_tar_member(
        &mut control_tar,
        ".PKGINFO",
        pkginfo.as_bytes(),
        ApkMember {
            mode: 0o644,
            mtime: build_date,
            typeflag: b'0',
            linkname: "",
            checksum: None,
        },
    )?;
    let control_gz = apk_gzip(&staging, &control_tar)?;
    let output = options
        .output_dir
        .join(format!("{PKGNAME}-{pkgver}.{arch}.apk"));
    let mut package = control_gz;
    package.extend_from_slice(&data_gz);
    fs::write(&output, package).map_err(|error| error.to_string())?;
    Ok(output)
}

fn dispatch(root: &Path, options: &Options) -> Result<Vec<PathBuf>, String> {
    let targets = selected_targets(options)?;
    if options.command == PackageCommand::All {
        let mut outputs = Vec::new();
        for &(target, info) in &targets {
            build_release(root, options.skip_build, target)?;
            let mut inner = options.clone();
            inner.skip_build = true;
            if info.musl {
                outputs.push(package_apk(root, &inner, target, info)?);
                outputs.push(package_tar(root, &inner, target, info)?);
            } else {
                outputs.push(package_arch(root, &inner, target, info)?);
                outputs.push(package_deb(root, &inner, target, info)?);
                outputs.push(package_rpm(root, &inner, target, info)?);
                outputs.push(package_tar(root, &inner, target, info)?);
            }
        }
        return Ok(outputs);
    }
    let (target, info) = targets[0];
    let path = match options.command {
        PackageCommand::Arch => package_arch(root, options, target, info)?,
        PackageCommand::Deb => package_deb(root, options, target, info)?,
        PackageCommand::Rpm => package_rpm(root, options, target, info)?,
        PackageCommand::Tar => package_tar(root, options, target, info)?,
        PackageCommand::Apk => package_apk(root, options, target, info)?,
        PackageCommand::All => unreachable!("handled above"),
    };
    Ok(vec![path])
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask parent");
    let result = parse_options(&args, root).and_then(|options| dispatch(root, &options));
    match result {
        Ok(paths) => {
            for path in paths {
                println!("{}", path.display());
            }
        }
        Err(error) => {
            eprintln!("xtask: {error}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_options_are_normalized() {
        assert_eq!(normalize_version("0.1.0-dev"), "0.1.0_dev");
        assert_eq!(normalize_version("1.2+git"), "1.2+git");
        let root = Path::new("/repo");
        let options = parse_options(
            &[
                "package-deb".into(),
                "--skip-build".into(),
                "--pkgrel".into(),
                "2".into(),
                "--out".into(),
                "/tmp/out".into(),
            ],
            root,
        )
        .unwrap();
        assert_eq!(options.command, PackageCommand::Deb);
        assert!(options.skip_build);
        assert_eq!(options.pkgrel, 2);
        assert_eq!(options.output_dir, PathBuf::from("/tmp/out"));
        for (name, command) in [
            ("package-arch", PackageCommand::Arch),
            ("package-rpm", PackageCommand::Rpm),
            ("package-tar", PackageCommand::Tar),
            ("package-apk", PackageCommand::Apk),
            ("package-all", PackageCommand::All),
        ] {
            assert_eq!(
                parse_options(&[name.into()], root).unwrap().command,
                command
            );
        }
        assert!(parse_options(&["unknown".into()], root).is_err());
        let cross = parse_options(
            &[
                "package-all".into(),
                "--target".into(),
                "aarch64-unknown-linux-gnu".into(),
                "--target".into(),
                "x86_64-unknown-linux-musl".into(),
            ],
            root,
        )
        .unwrap();
        assert_eq!(
            cross.targets,
            vec![
                "aarch64-unknown-linux-gnu".to_owned(),
                "x86_64-unknown-linux-musl".to_owned()
            ]
        );
        assert!(
            parse_options(
                &[
                    "package-deb".into(),
                    "--target".into(),
                    "aarch64-unknown-linux-gnu".into(),
                    "--target".into(),
                    "riscv64gc-unknown-linux-gnu".into(),
                ],
                root,
            )
            .is_err()
        );
        assert!(
            parse_options(
                &[
                    "package-tar".into(),
                    "--target".into(),
                    "not-a-target".into()
                ],
                root
            )
            .is_err()
        );
    }

    #[test]
    fn packaging_targets_and_apk_metadata_are_valid() {
        let gnu = target_info("aarch64-unknown-linux-gnu").unwrap();
        assert_eq!(gnu.arch_pkg, "aarch64");
        assert_eq!(gnu.deb_arch, Some("arm64"));
        assert_eq!(gnu.rpm_arch, Some("aarch64"));
        assert!(gnu.is_64bit && !gnu.musl);
        let musl = target_info("riscv64gc-unknown-linux-musl").unwrap();
        assert_eq!(musl.apk_arch, Some("riscv64"));
        assert_eq!(musl.tar_arch, "riscv64");
        assert!(musl.musl && musl.is_64bit);
        let arm = target_info("armv7-unknown-linux-gnueabihf").unwrap();
        assert_eq!(arm.arch_pkg, "armv7h");
        assert_eq!(arm.deb_arch, Some("armhf"));
        assert_eq!(arm.rpm_arch, Some("armv7hl"));
        assert!(!arm.is_64bit);
        assert_eq!(apk_version("0.1.0-dev", 1), "0.1.0_pre-r1");
        assert_eq!(apk_version("1.2.3", 4), "1.2.3-r4");
        assert_eq!(apk_version("1.2+git", 2), "1.2_git-r2");
        let record = apk_pax_record("ctime", "0");
        assert_eq!(record, b"11 ctime=0\n");
        let checksum = apk_file_checksum(b"abc");
        assert_eq!(checksum.len(), 40);
        assert_eq!(sha256_hex(b"abc").len(), 64);
        let header = apk_tar_header("file", 3, 0o644, 0, b'0', "").unwrap();
        assert_eq!(&header[257..263], b"ustar\0");
        let sum: u32 = header
            .iter()
            .enumerate()
            .map(|(index, byte)| {
                if (148..156).contains(&index) {
                    u32::from(b' ')
                } else {
                    u32::from(*byte)
                }
            })
            .sum();
        let expected = format!("{sum:06o}\0 ");
        assert_eq!(&header[148..156], expected.as_bytes());
    }

    #[test]
    fn glibc_symbol_scan_picks_numeric_maximum() {
        assert_eq!(
            max_glibc_symbol(b"x\0GLIBC_2.17\0GLIBC_2.34\0GLIBC_2.9\0GLIBC_PRIVATE\0").as_deref(),
            Some("2.34")
        );
        assert_eq!(
            max_glibc_symbol(b"GLIBC_2.2.5\0GLIBC_2.3\0").as_deref(),
            Some("2.3")
        );
        assert_eq!(max_glibc_symbol(b"no symbols"), None);
        assert_eq!(version_parts("2.43"), Some(vec![2, 43]));
        assert_eq!(version_parts("2.43."), None);
    }

    #[test]
    fn ar_members_have_valid_headers_and_padding() {
        let mut archive = b"!<arch>\n".to_vec();
        append_ar_member(&mut archive, "debian-binary", 123, b"2.0\n").unwrap();
        append_ar_member(&mut archive, "control.tar.gz", 123, b"abc").unwrap();
        assert_eq!(&archive[..8], b"!<arch>\n");
        let header = &archive[8..68];
        assert_eq!(&header[..16], b"debian-binary   ");
        assert_eq!(&header[16..28], b"123         ");
        assert_eq!(&header[28..34], b"0     ");
        assert_eq!(&header[34..40], b"0     ");
        assert_eq!(&header[40..48], b"100644  ");
        assert_eq!(&header[48..58], b"4         ");
        assert_eq!(&header[58..60], b"`\n");
        assert_eq!(&archive[68..72], b"2.0\n");
        // Second member starts immediately (4-byte payload is even).
        let second = &archive[72..132];
        assert_eq!(&second[..16], b"control.tar.gz  ");
        // Odd payload gets a newline pad byte.
        assert_eq!(*archive.last().unwrap(), b'\n');
        assert!(append_ar_member(&mut archive, "too-long-member-name", 1, b"").is_err());
    }
}
