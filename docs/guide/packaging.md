# Packaging

Ghosts-I2P packages the daemon, Slint UI, user service files, desktop launcher,
icon and documentation using the Rust `xtask` crate. Package generation is
separate from the ordinary workspace build, and release artifacts should be
built deliberately by the operator.

## Commands

For build prerequisites, individual format commands, install steps and
reproducible build options, see
[Building and packaging](build-and-package.md) or the detailed
[PACKAGING.md](../PACKAGING.md) reference.

From the repository root:

```bash
cargo run --locked --offline -p xtask -- package-all
```

Individual formats:

| Command | Output |
| --- | --- |
| `package-arch` | Arch/CachyOS `.pkg.tar.zst` (glibc target) |
| `package-deb` | Debian/Ubuntu `.deb` (glibc target) |
| `package-rpm` | Fedora/RHEL/openSUSE `.rpm` (glibc target) |
| `package-apk` | Alpine `.apk` (musl target) |
| `package-tar` | Generic glibc or musl `.tar.gz` |
| `package-all` | Every applicable format for each selected target |

Outputs are written under `target/package/`. Every command accepts repeatable
`--target TRIPLE` for `package-all` (one target for single-format commands), so
a cross-compiled target with installed Rust std libraries and linker can be
packaged the same way as the native host. Current mappings cover x86_64,
aarch64, riscv64, armv7, i686, powerpc64le, s390x and loong64 for glibc, plus
x86_64, aarch64 and riscv64 for musl/APK. The Arch package is installed with
`sudo pacman -U FILE`; Debian with `sudo apt install ./FILE`; RPM with
`sudo dnf install FILE` or `sudo zypper install FILE`; APK with `apk add
--allow-untrusted FILE` (unsigned local artifact).

## Included integration

Packages provide the systemd user service template, desktop autostart entry,
launcher and icon. On first start the packaged user service creates
`~/.config/ghosts-i2p/ghosts-i2p.conf` and the private store under
`~/.local/share/ghosts-i2p/router`. Built-in defaults use
non-conflicting Ghosts-I2P local ports (HTTP proxy 14444, SOCKS 14447, web
console 17070, SAM 17656, I2CP 17654, NTCP2/SSU2 51777), enable HTTP/SOCKS
proxies, NTCP2/SSU2 and reseed mirrors/certificates, disable the web console,
SAM and UPnP by default, and log at `info` on stdout. Enable `upnp.enabled=true`
to map TCP+UDP and auto-publish the external IPv4 for NTCP2/SSU2; otherwise the
service stays unpublished/local UI unless `host=`/`--advertise` is configured. The Settings UI edits
the config for live/restart application; `--geoip` can be added through a user
service override when needed.

## Portability notes

glibc packages link the target toolchain's sysroot, so build with the oldest
supported glibc to maximize portability; `xtask` scans `GLIBC_*` symbol versions
in both binaries and writes matching Debian/RPM requirements. musl targets link
static binaries from Rust's self-contained musl libc/CRT (`-C
link-self-contained=yes -C target-feature=+crt-static` when cross-linking with
an external GCC driver) and produce Alpine `.apk` packages plus static tarballs.
The Slint UI enables `fontconfig-dlopen` through the existing `i-slint-common`
graph, so it does not hard-link libfontconfig; packages still declare common
desktop runtime libraries for runtime loading. The workspace enforces pure Rust
application code; the `xtask` tool uses reviewed Rust crates including the RPM
writer and SHA-1/SHA-256 for APK metadata, with no native runtime fallback or
C/C++ backend. Package signing and repository publication are separate release
operations and are not performed by the test suite. See
[PACKAGING.md](../PACKAGING.md) for the detailed installation layout, target
matrix and release notes.
