//! Rust packaging automation for Ghosts (Arch/CachyOS `.pkg.tar.zst`).
//! Builds a staged root, generates Arch package metadata and invokes the
//! standard `bsdtar`/`gzip`/`zstd` packaging tools; no shell scripts.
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
const DEPENDS: &[&str] = &[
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    skip_build: bool,
    pkgrel: u32,
    output_dir: PathBuf,
}

fn usage() -> &'static str {
    "usage: cargo run --release -p xtask -- package-arch [--skip-build] [--pkgrel N] [--out DIR]\n"
}

fn parse_options(args: &[String], root: &Path) -> Result<Options, String> {
    let mut options = Options {
        skip_build: false,
        pkgrel: 1,
        output_dir: root.join("target/package"),
    };
    let Some((command, rest)) = args.split_first() else {
        return Err(usage().trim().to_owned());
    };
    if command != "package-arch" {
        return Err(format!("unknown xtask command: {command}\n{}", usage()));
    }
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
            other => return Err(format!("unknown package-arch option: {other}")),
        }
        index += 1;
    }
    Ok(options)
}

fn package_version(root: &Path) -> Result<String, String> {
    let text = fs::read_to_string(root.join("Cargo.toml")).map_err(|error| error.to_string())?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("version = \"") {
            let value = value.split('"').next().ok_or("missing version")?;
            return Ok(normalize_version(value));
        }
    }
    Err("workspace version not found".to_owned())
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

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::write(path, bytes).map_err(|error| error.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| error.to_string())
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
    child
        .stdin
        .take()
        .ok_or_else(|| format!("{program} stdin unavailable"))?
        .write_all(input)
        .map_err(|error| error.to_string())?;
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!("{program} failed: {}", output.status));
    }
    Ok(output.stdout)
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

fn package_arch(root: &Path, options: &Options) -> Result<PathBuf, String> {
    if !options.skip_build {
        let status = Command::new("cargo")
            .args(["build", "--locked", "--offline", "--release", "--workspace"])
            .current_dir(root)
            .status()
            .map_err(|error| format!("cannot run cargo: {error}"))?;
        if !status.success() {
            return Err("cargo build failed".to_owned());
        }
    }
    let daemon = root.join("target/release/ghosts");
    let ui = root.join("target/release/ghosts-ui");
    for binary in [&daemon, &ui] {
        if !binary.is_file() {
            return Err(format!("missing release binary {}", binary.display()));
        }
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        other => return Err(format!("unsupported package architecture: {other}")),
    };
    let service =
        fs::read(root.join("contrib/ghosts-package.service")).map_err(|error| error.to_string())?;
    let desktop =
        fs::read(root.join("contrib/ghosts-ui.desktop")).map_err(|error| error.to_string())?;
    let version = package_version(root)?;
    let full_version = format!("{version}-{}", options.pkgrel);
    fs::create_dir_all(&options.output_dir).map_err(|error| error.to_string())?;
    let package_dir = root.join("target/package");
    fs::create_dir_all(&package_dir).map_err(|error| error.to_string())?;
    let staging = package_dir.join("ghosts-root");
    if staging.exists() {
        fs::remove_dir_all(&staging).map_err(|error| error.to_string())?;
    }
    fs::create_dir_all(staging.join("usr/bin")).map_err(|error| error.to_string())?;

    write_file(
        &staging.join("usr/bin/ghosts"),
        &fs::read(&daemon).map_err(|error| error.to_string())?,
        0o755,
    )?;
    write_file(
        &staging.join("usr/bin/ghosts-ui"),
        &fs::read(&ui).map_err(|error| error.to_string())?,
        0o755,
    )?;
    write_file(
        &staging.join("usr/share/applications/ghosts-ui.desktop"),
        &desktop,
        0o644,
    )?;
    write_file(
        &staging.join("usr/lib/systemd/user/ghosts.service"),
        &service,
        0o644,
    )?;
    write_file(
        &staging.join("usr/share/icons/hicolor/128x128/apps/ghosts.png"),
        &fs::read(root.join("ui/tray-icon.png")).map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &staging.join("usr/share/doc/ghosts/README.md"),
        &fs::read(root.join("README.md")).map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &staging.join("usr/share/doc/ghosts/PACKAGING.md"),
        &fs::read(root.join("docs/PACKAGING.md")).map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &staging.join("usr/share/doc/ghosts/LICENSE"),
        &fs::read(root.join("LICENSE")).map_err(|error| error.to_string())?,
        0o644,
    )?;
    write_file(
        &staging.join("usr/share/doc/ghosts/NOTICE.md"),
        &fs::read(root.join("NOTICE.md")).map_err(|error| error.to_string())?,
        0o644,
    )?;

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
    pkginfo.push_str("license = BSD-3-Clause\n");
    for depend in DEPENDS {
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

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask parent");
    let result = parse_options(&args, root).and_then(|options| package_arch(root, &options));
    match result {
        Ok(path) => println!("{}", path.display()),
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
                "package-arch".into(),
                "--skip-build".into(),
                "--pkgrel".into(),
                "2".into(),
                "--out".into(),
                "/tmp/out".into(),
            ],
            root,
        )
        .unwrap();
        assert!(options.skip_build);
        assert_eq!(options.pkgrel, 2);
        assert_eq!(options.output_dir, PathBuf::from("/tmp/out"));
        assert!(parse_options(&["unknown".into()], root).is_err());
    }
}
