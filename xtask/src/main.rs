//! Rust packaging automation for Ghosts:
//! - `package-arch` — CachyOS/Arch `.pkg.tar.zst`
//! - `package-deb`  — Debian/Ubuntu `.deb`
//! - `package-rpm`  — Fedora/RHEL/openSUSE `.rpm`
//! - `package-tar`  — distribution-neutral `.tar.gz`
//! - `package-all`  — build all of the above after one release build
//!
//! No shell scripts are used. Arch uses `bsdtar`/`gzip`/`zstd`; Debian uses
//! GNU `tar`/`gzip`/`xz`/`md5sum` plus an in-process ar writer; RPM uses the
//! pure-Rust `rpm` builder; the generic tarball uses GNU `tar`/`gzip`.
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PKGNAME: &str = "ghosts";
const PKGDESC: &str = "Pure-Rust I2P router daemon and Slint desktop client";
const PACKAGER: &str = "Ghosts Developer <ghosts@localhost>";
const PKG_DESCRIPTION: &str = "Ghosts is an experimental pure-Rust I2P router daemon with a separate\nSlint desktop client. The daemon owns identities, sockets, routing and\ntimers; the UI communicates only over a same-user Unix control socket.\nNo anonymity protection is active in this experimental build.";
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
    "libc.so.6()(64bit)",
    "libm.so.6()(64bit)",
    "libgcc_s.so.1()(64bit)",
    "libfontconfig.so.1()(64bit)",
    "libfreetype.so.6()(64bit)",
    "libexpat.so.1()(64bit)",
    "libpng16.so.16()(64bit)",
    "libz.so.1()(64bit)",
    "libbz2.so.1.0()(64bit)",
    "libbrotlidec.so.1()(64bit)",
    "libX11.so.6()(64bit)",
    "libxcb.so.1()(64bit)",
    "libxkbcommon.so.0()(64bit)",
    "libxkbcommon-x11.so.0()(64bit)",
    "libXcursor.so.1()(64bit)",
    "libXi.so.6()(64bit)",
    "libXrender.so.1()(64bit)",
    "libwayland-client.so.0()(64bit)",
    "libwayland-egl.so.1()(64bit)",
    "libEGL.so.1()(64bit)",
    "libGL.so.1()(64bit)",
    "libGLX.so.0()(64bit)",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageCommand {
    Arch,
    Deb,
    Rpm,
    Tar,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    command: PackageCommand,
    skip_build: bool,
    pkgrel: u32,
    output_dir: PathBuf,
}

fn usage() -> &'static str {
    "usage: cargo run --release -p xtask -- <package-arch|package-deb|package-rpm|package-tar|package-all> [--skip-build] [--pkgrel N] [--out DIR]\n"
}

fn parse_options(args: &[String], root: &Path) -> Result<Options, String> {
    let mut options = Options {
        command: PackageCommand::Arch,
        skip_build: false,
        pkgrel: 1,
        output_dir: root.join("target/package"),
    };
    let Some((command, rest)) = args.split_first() else {
        return Err(usage().trim().to_owned());
    };
    options.command = match command.as_str() {
        "package-arch" => PackageCommand::Arch,
        "package-deb" => PackageCommand::Deb,
        "package-rpm" => PackageCommand::Rpm,
        "package-tar" => PackageCommand::Tar,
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
            other => return Err(format!("unknown package option: {other}")),
        }
        index += 1;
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

fn detect_glibc_requirement(root: &Path) -> Result<Option<String>, String> {
    let mut best: Option<(Vec<u32>, String)> = None;
    for binary in [
        root.join("target/release/ghosts"),
        root.join("target/release/ghosts-ui"),
    ] {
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

fn supported_arch() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        other => Err(format!("unsupported package architecture: {other}")),
    }
}

fn deb_arch() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        other => Err(format!("unsupported Debian architecture: {other}")),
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

fn build_release(root: &Path, skip_build: bool) -> Result<(), String> {
    if !skip_build {
        let status = Command::new("cargo")
            .args(["build", "--locked", "--offline", "--release", "--workspace"])
            .current_dir(root)
            .status()
            .map_err(|error| format!("cannot run cargo: {error}"))?;
        if !status.success() {
            return Err("cargo build failed".to_owned());
        }
    }
    for binary in [
        root.join("target/release/ghosts"),
        root.join("target/release/ghosts-ui"),
    ] {
        if !binary.is_file() {
            return Err(format!("missing release binary {}", binary.display()));
        }
    }
    Ok(())
}

/// Stage the common package payload under `staging/usr/...`.
fn stage_payload(root: &Path, staging: &Path) -> Result<(), String> {
    reset_dir(staging)?;
    for (relative, source, mode) in [
        ("usr/bin/ghosts", root.join("target/release/ghosts"), 0o755),
        (
            "usr/bin/ghosts-ui",
            root.join("target/release/ghosts-ui"),
            0o755,
        ),
        (
            "usr/share/applications/ghosts-ui.desktop",
            root.join("contrib/ghosts-ui.desktop"),
            0o644,
        ),
        (
            "usr/lib/systemd/user/ghosts.service",
            root.join("contrib/ghosts-package.service"),
            0o644,
        ),
        (
            "usr/share/icons/hicolor/scalable/apps/ghosts.svg",
            root.join("ui/tray-icon.svg"),
            0o644,
        ),
        (
            "usr/share/icons/hicolor/128x128/apps/ghosts.png",
            root.join("ui/tray-icon.png"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts/README.md",
            root.join("README.md"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts/PACKAGING.md",
            root.join("docs/PACKAGING.md"),
            0o644,
        ),
        ("usr/share/doc/ghosts/LICENSE", root.join("LICENSE"), 0o644),
        (
            "usr/share/doc/ghosts/NOTICE.md",
            root.join("NOTICE.md"),
            0o644,
        ),
        (
            "usr/share/doc/ghosts/THIRD_PARTY_LICENSES.md",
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
                .join("usr/share/ghosts/certificates/reseed")
                .join(name),
            &fs::read(&cert).map_err(|error| error.to_string())?,
            0o644,
        )?;
    }
    Ok(())
}

fn package_arch(root: &Path, options: &Options) -> Result<PathBuf, String> {
    build_release(root, options.skip_build)?;
    let arch = supported_arch()?;
    let version = package_version(root)?;
    let full_version = format!("{version}-{}", options.pkgrel);
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-root-arch");
    stage_payload(root, &staging)?;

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
    pkginfo.push_str("# Generated by Ghosts xtask\n");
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
    let tar_path = package_dir.join("ghosts.pkg.tar");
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

fn package_deb(root: &Path, options: &Options) -> Result<PathBuf, String> {
    build_release(root, options.skip_build)?;
    let raw = raw_version(root)?;
    let version = format!("{raw}-{}", options.pkgrel);
    let arch = deb_arch()?;
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-root-deb");
    stage_payload(root, &staging)?;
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
    let control_dir = package_dir.join("ghosts-deb-control");
    reset_dir(&control_dir)?;
    let libc_dep = match detect_glibc_requirement(root)? {
        Some(version) => format!("libc6 (>= {version})"),
        None => "libc6".to_owned(),
    };
    let control = format!(
        "Package: {PKGNAME}\nVersion: {version}\nSection: net\nPriority: optional\nArchitecture: {arch}\nMaintainer: {PACKAGER}\nInstalled-Size: {installed_kib}\nDepends: {libc_dep}, {DEB_DEPENDS_AFTER_LIBC}\nDescription: {PKGDESC}\n Ghosts is an experimental pure-Rust I2P router with a separate Slint\n desktop client. The daemon owns identities, sockets, routing and timers;\n the UI communicates only over a same-user Unix control socket.\n .\n No anonymity protection is active in this experimental build.\n"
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

fn package_rpm(root: &Path, options: &Options) -> Result<PathBuf, String> {
    build_release(root, options.skip_build)?;
    let arch = supported_arch()?;
    let version = package_version(root)?;
    let release = options.pkgrel.to_string();
    let build_date = build_epoch()?;
    let rpm_build_date = u32::try_from(build_date)
        .map_err(|_| "SOURCE_DATE_EPOCH exceeds RPM timestamp range".to_owned())?;
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-root-rpm");
    stage_payload(root, &staging)?;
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
        .build_host("ghosts.local")
        .default_file_attrs(Some(0o644), Some("root".into()), Some("root".into()))
        .default_dir_attrs(Some(0o755), Some("root".into()), Some("root".into()));
    for require in RPM_REQUIRES {
        builder = builder.requires(rpm::Dependency::any(*require));
    }
    if let Some(glibc) = detect_glibc_requirement(root)? {
        builder = builder.requires(rpm::Dependency::greater_eq("glibc", glibc));
    }
    builder = builder
        .with_dir_entry(rpm::FileOptions::dir("/usr/share/doc/ghosts"))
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

fn package_tar(root: &Path, options: &Options) -> Result<PathBuf, String> {
    build_release(root, options.skip_build)?;
    let raw = raw_version(root)?;
    let arch = supported_arch()?;
    let build_date = build_epoch()?;
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let bundle = package_dir.join("ghosts-tar");
    reset_dir(&bundle)?;
    let top_name = format!("{PKGNAME}-{raw}-linux-{arch}");
    let top = bundle.join(&top_name);
    stage_payload(root, &top)?;
    // Make the extracted tarball friendlier: bin/, share/ at the top level.
    fs::rename(top.join("usr/bin"), top.join("bin")).map_err(|error| error.to_string())?;
    fs::rename(top.join("usr/share"), top.join("share")).map_err(|error| error.to_string())?;
    // The packaged systemd unit is for distro `/usr` installs; the tarball uses
    // `ghosts --install-user` to generate a unit pointing at the extracted path.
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
        .join(format!("{PKGNAME}-{raw}-linux-{arch}.tar.gz"));
    fs::write(&output, compressed).map_err(|error| error.to_string())?;
    Ok(output)
}

fn dispatch(root: &Path, options: &Options) -> Result<Vec<PathBuf>, String> {
    if options.command == PackageCommand::All {
        build_release(root, options.skip_build)?;
        let mut inner = options.clone();
        inner.skip_build = true;
        return Ok(vec![
            package_arch(root, &inner)?,
            package_deb(root, &inner)?,
            package_rpm(root, &inner)?,
            package_tar(root, &inner)?,
        ]);
    }
    let path = match options.command {
        PackageCommand::Arch => package_arch(root, options)?,
        PackageCommand::Deb => package_deb(root, options)?,
        PackageCommand::Rpm => package_rpm(root, options)?,
        PackageCommand::Tar => package_tar(root, options)?,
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
            ("package-all", PackageCommand::All),
        ] {
            assert_eq!(
                parse_options(&[name.into()], root).unwrap().command,
                command
            );
        }
        assert!(parse_options(&["unknown".into()], root).is_err());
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
