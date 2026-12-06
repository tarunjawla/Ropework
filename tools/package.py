#!/usr/bin/env python3
"""Writes the Homebrew formula and the winget manifests for a release, from the checksums
of its downloads. The release workflow runs it and attaches the results to the release;
publishing them (to a Homebrew tap, or as a pull request to winget-pkgs) is done by hand.
See packaging/README.md.

    python3 tools/package.py VERSION CHECKSUM_FOLDER OUT_FOLDER

CHECKSUM_FOLDER holds the .sha256 files from the release, one per download.
"""
import sys
from pathlib import Path

REPO = "https://github.com/tarunjawla/Ropework"
DESCRIPTION = "Experimental file encryption designed to survive any one of its algorithms breaking"
TARGETS = ["macos-arm64", "linux-x86_64", "linux-arm64", "windows-x86_64"]


def checksums(folder, version):
    found = {}
    for target in TARGETS:
        extension = "zip" if target.startswith("windows") else "tar.gz"
        name = f"ropework-v{version}-{target}.{extension}"
        path = Path(folder) / f"{name}.sha256"
        digest = path.read_text().split()[0].lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise SystemExit(f"{path}: not a SHA-256 checksum")
        found[target] = (f"{REPO}/releases/download/v{version}/{name}", digest)
    return found


def homebrew(version, files):
    def block(target):
        url, digest = files[target]
        return f'      url "{url}"\n      sha256 "{digest}"\n'

    return f'''# Homebrew formula for Ropework {version}, made by tools/package.py.
class Ropework < Formula
  desc "{DESCRIPTION}"
  homepage "{REPO}"
  version "{version}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
{block("macos-arm64")}    end
  end

  on_linux do
    on_intel do
{block("linux-x86_64")}    end
    on_arm do
{block("linux-arm64")}    end
  end

  def install
    bin.install "ropework"
  end

  test do
    system bin/"ropework", "keygen", "--out", testpath/"me", "--no-passphrase"
    (testpath/"note.txt").write "hello"
    system bin/"ropework", "encrypt", testpath/"note.txt", "--to", testpath/"me.pub"
    system bin/"ropework", "decrypt", testpath/"note.txt.rope", "--key", testpath/"me.key",
           "--out", testpath/"opened.txt"
    assert_equal "hello", (testpath/"opened.txt").read
  end
end
'''


def winget(version):
    identifier = "tarunjawla.Ropework"
    head = lambda kind: (  # noqa: E731
        f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.{kind}.1.10.0.schema.json\n\n"
        f"PackageIdentifier: {identifier}\nPackageVersion: {version}\n"
    )
    tail = lambda kind: f"ManifestType: {kind}\nManifestVersion: 1.10.0\n"  # noqa: E731
    return identifier, {
        f"{identifier}.yaml": head("version") + "DefaultLocale: en-US\n" + tail("version"),
        f"{identifier}.locale.en-US.yaml": head("defaultLocale") + f"""PackageLocale: en-US
Publisher: tarunjawla
PublisherUrl: https://github.com/tarunjawla
PublisherSupportUrl: {REPO}/issues
PackageName: Ropework
PackageUrl: {REPO}
License: MIT OR Apache-2.0
LicenseUrl: {REPO}/blob/main/LICENSE-MIT
ShortDescription: {DESCRIPTION}
Description: |-
  Encrypts files with four key-sharing algorithms at once (ML-KEM, HQC, NTRU Prime and RSA)
  and two ciphers, so that breaking any one of them doesn't reveal the files. Experimental:
  not proven and not audited.
Moniker: ropework
Tags:
- encryption
- post-quantum
- cli
ReleaseNotesUrl: {REPO}/releases/tag/v{version}
""" + tail("defaultLocale"),
    }


def winget_installer(version, files, identifier):
    url, digest = files["windows-x86_64"]
    return f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.10.0.schema.json

PackageIdentifier: {identifier}
PackageVersion: {version}
InstallerType: zip
NestedInstallerType: portable
Installers:
- Architecture: x64
  NestedInstallerFiles:
  - RelativeFilePath: ropework-v{version}-windows-x86_64/ropework.exe
    PortableCommandAlias: ropework
  InstallerUrl: {url}
  InstallerSha256: {digest.upper()}
  Dependencies:
    PackageDependencies:
    - PackageIdentifier: Microsoft.VCRedist.2015+.x64
ManifestType: installer
ManifestVersion: 1.10.0
"""


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    version, checksum_folder, out = sys.argv[1].removeprefix("v"), sys.argv[2], Path(sys.argv[3])
    files = checksums(checksum_folder, version)
    out.mkdir(parents=True, exist_ok=True)
    (out / "ropework.rb").write_text(homebrew(version, files))
    identifier, manifests = winget(version)
    manifests[f"{identifier}.installer.yaml"] = winget_installer(version, files, identifier)
    for name, text in manifests.items():
        (out / name).write_text(text)
    print("\n".join(str(out / name) for name in ["ropework.rb", *manifests]))


if __name__ == "__main__":
    main()
