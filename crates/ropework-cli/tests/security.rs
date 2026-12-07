//! Regression tests for the findings of the security audit (audit/SECURITY_FINDINGS.md),
//! through the real `ropework` command and the real reference plugins.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn run(folder: &Path, path: Option<&str>, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ropework"));
    command
        .current_dir(folder)
        .env_remove("ROPEWORK_PASSPHRASE")
        .env_remove("ROPEWORK_RECOVERY")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = path {
        command.env("PATH", path).env("STORE", folder.join("store"));
    }
    command.output().unwrap()
}

fn works(folder: &Path, path: Option<&str>, arguments: &[&str]) -> Vec<u8> {
    let output = run(folder, path, arguments);
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

// RW-AUDIT-01: `--from` means "only if they signed it", also when the result goes to
// standard output. Nothing may reach the pipe from a file that wasn't signed by them.
#[test]
fn rw_audit_01_nothing_reaches_standard_output_from_the_wrong_sender() {
    let folder = TempDir::new().unwrap();
    let dir = folder.path();
    for who in ["ana", "ben", "eve"] {
        works(
            dir,
            None,
            &["keygen", "--out", who, "--no-passphrase", "--name", who],
        );
    }
    let payload = "echo this came from Eve\n".repeat(10_000);
    fs::write(dir.join("payload.sh"), &payload).unwrap();
    works(
        dir,
        None,
        &[
            "encrypt",
            "payload.sh",
            "--to",
            "ben.pub",
            "--out",
            "unsigned.rope",
        ],
    );
    works(
        dir,
        None,
        &[
            "encrypt",
            "payload.sh",
            "--to",
            "ben.pub",
            "--from",
            "eve.key",
            "--out",
            "eve.rope",
        ],
    );
    for file in ["unsigned.rope", "eve.rope"] {
        let output = run(
            dir,
            None,
            &[
                "decrypt", file, "--key", "ben.key", "--from", "ana.pub", "--out", "-",
            ],
        );
        assert!(!output.status.success(), "{file} was accepted");
        assert!(
            output.stdout.is_empty(),
            "{file}: {} bytes reached the pipe",
            output.stdout.len()
        );
    }

    // A file Ana did sign still streams out in full.
    works(
        dir,
        None,
        &[
            "encrypt",
            "payload.sh",
            "--to",
            "ben.pub",
            "--from",
            "ana.key",
            "--out",
            "ana.rope",
        ],
    );
    let out = works(
        dir,
        None,
        &[
            "decrypt", "ana.rope", "--key", "ben.key", "--from", "ana.pub", "--out", "-",
        ],
    );
    assert_eq!(out, payload.as_bytes());
}

/// Stand-ins for the services behind the reference plugins, keeping items as files in
/// $STORE. They behave like the real commands on the calls the plugins make: adding an item
/// that exists fails unless asked to update it, and looking up a missing item fails.
const SECURITY: &str = r#"#!/bin/sh
item() { while [ $# -gt 0 ]; do [ "$1" = -a ] && echo "$2"; shift; done; }
case "$1" in
  -i)
    while read -r command rest; do
      [ "$command" = add-generic-password ] || exit 2
      set -- $rest
      update=0; account=; secret=
      while [ $# -gt 0 ]; do
        case $1 in -U) update=1 ;; -a) account=$2; shift ;; -w) secret=$2; shift ;; -s) shift ;; esac
        shift
      done
      if [ -e "$STORE/$account" ] && [ $update = 0 ]; then
        echo "security: The specified item already exists in the keychain." >&2
        continue  # like `security -i`, carry on with the next command
      fi
      printf '%s' "$secret" > "$STORE/$account"
    done ;;
  find-generic-password)
    account=$(item "$@")
    [ -e "$STORE/$account" ] || { echo "security: The specified item could not be found." >&2; exit 44; }
    case " $* " in *" -w "*) cat "$STORE/$account"; echo ;; *) echo "keychain: item $account" ;; esac ;;
  *) exit 2 ;;
esac
"#;

const SECRET_TOOL: &str = r#"#!/bin/sh
account() { while [ $# -gt 0 ]; do [ "$1" = account ] && echo "$2"; shift; done; }
case "$1" in
  store) account=$(account "$@"); cat > "$STORE/$account" ;;
  lookup) account=$(account "$@"); [ -e "$STORE/$account" ] || exit 1; cat "$STORE/$account" ;;
  *) exit 2 ;;
esac
"#;

#[cfg(unix)]
fn with_stand_in(name: &str, script: &str) -> (TempDir, String) {
    use std::os::unix::fs::PermissionsExt;
    let folder = TempDir::new().unwrap();
    let bin = folder.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(folder.path().join("store")).unwrap();
    let tool = bin.join(name);
    fs::write(&tool, script).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let plugins: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "plugins"]
        .iter()
        .collect();
    let path = format!(
        "{}:{}:{}",
        bin.display(),
        plugins.display(),
        std::env::var("PATH").unwrap()
    );
    (folder, path)
}

/// RW-AUDIT-06: locking a key under an item name that is already in use must fail, and
/// must leave the key that uses it working. Rotation is where this used to lose keys.
#[cfg(unix)]
fn reusing_an_item_name_never_loses_a_key(plugin: &str, tool: &str, script: &str) {
    let (folder, path) = with_stand_in(tool, script);
    let (dir, path) = (folder.path(), Some(path.as_str()));
    let lock = format!("{plugin}:me");
    works(
        dir,
        path,
        &[
            "keygen",
            "--out",
            "old",
            "--name",
            "Ana",
            "--lock-with",
            &lock,
        ],
    );
    fs::write(dir.join("note.txt"), "for the old key").unwrap();
    works(
        dir,
        path,
        &[
            "encrypt",
            "note.txt",
            "--to",
            "old.pub",
            "--out",
            "note.rope",
        ],
    );

    let output = run(
        dir,
        path,
        &[
            "rotate",
            "--key",
            "old.key",
            "--card",
            "old.pub",
            "--out",
            "new",
            "--lock-with",
            &lock,
        ],
    );
    assert!(
        !output.status.success(),
        "{plugin}: rotate reused the item 'me'"
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("already"), "{plugin}: {error}");
    for left in ["new.key", "new.pub", "new.replaces.pub"] {
        assert!(!dir.join(left).exists(), "{plugin}: {left} was written");
    }
    let opened = works(
        dir,
        path,
        &["decrypt", "note.rope", "--key", "old.key", "--out", "-"],
    );
    assert_eq!(opened, b"for the old key");

    // With no item name, every key used to share one item.
    let bare = plugin.to_string();
    works(
        dir,
        path,
        &[
            "keygen",
            "--out",
            "first",
            "--name",
            "A",
            "--lock-with",
            &bare,
        ],
    );
    let output = run(
        dir,
        path,
        &[
            "keygen",
            "--out",
            "second",
            "--name",
            "B",
            "--lock-with",
            &bare,
        ],
    );
    assert!(
        !output.status.success(),
        "{plugin}: a second key took the default item"
    );
    works(
        dir,
        path,
        &[
            "encrypt",
            "note.txt",
            "--to",
            "first.pub",
            "--out",
            "first.rope",
        ],
    );
    works(
        dir,
        path,
        &["decrypt", "first.rope", "--key", "first.key", "--out", "-"],
    );

    // A new name still works, and both keys open.
    works(
        dir,
        path,
        &[
            "rotate",
            "--key",
            "old.key",
            "--card",
            "old.pub",
            "--out",
            "new",
            "--lock-with",
            &format!("{plugin}:me-2"),
        ],
    );
    works(
        dir,
        path,
        &["decrypt", "note.rope", "--key", "old.key", "--out", "-"],
    );
    works(
        dir,
        path,
        &[
            "encrypt", "note.txt", "--to", "new.pub", "--out", "new.rope",
        ],
    );
    works(
        dir,
        path,
        &["decrypt", "new.rope", "--key", "new.key", "--out", "-"],
    );
}

#[cfg(unix)]
#[test]
fn rw_audit_06_macos_keychain_plugin_never_replaces_an_item() {
    reusing_an_item_name_never_loses_a_key("macos-keychain", "security", SECURITY);
}

#[cfg(unix)]
#[test]
fn rw_audit_06_secret_service_plugin_never_replaces_an_item() {
    reusing_an_item_name_never_loses_a_key("secret-service", "secret-tool", SECRET_TOOL);
}

// RW-AUDIT-03: `inspect --key` must not say a key opens a format 3 file it can't open.
#[test]
fn rw_audit_03_inspect_does_not_claim_a_wrong_key_opens_a_format_3_file() {
    let folder = TempDir::new().unwrap();
    let dir = folder.path();
    works(
        dir,
        None,
        &[
            "keygen",
            "--out",
            "stranger",
            "--no-passphrase",
            "--name",
            "S",
        ],
    );
    let v3: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "ropework-core",
        "tests",
        "v3",
        "unsigned.rope",
    ]
    .iter()
    .collect();
    let output = run(
        dir,
        None,
        &["inspect", v3.to_str().unwrap(), "--key", "stranger.key"],
    );
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(
        shown.contains("Opens with: none of the keys given"),
        "{shown}"
    );
}

// RW-AUDIT-04: the command refuses spoofing names with a clear message.
#[test]
fn rw_audit_04_keygen_refuses_a_name_that_reverses_text() {
    let folder = TempDir::new().unwrap();
    let output = run(
        folder.path(),
        None,
        &[
            "keygen",
            "--out",
            "x",
            "--no-passphrase",
            "--name",
            "Ana\u{202E}evil",
        ],
    );
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("name"), "{error}");
}
