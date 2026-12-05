//! Runs the real `ropework` command.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

fn ropework(folder: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ropework"))
        .current_dir(folder)
        .env("ROPEWORK_PASSPHRASE", "correct horse")
        .args(arguments)
        .output()
        .unwrap()
}

fn works(folder: &Path, arguments: &[&str]) -> String {
    let output = ropework(folder, arguments);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn fails(folder: &Path, arguments: &[&str]) -> String {
    let output = ropework(folder, arguments);
    assert!(!output.status.success(), "{arguments:?} should have failed");
    String::from_utf8(output.stderr).unwrap()
}

fn folder_with_keys() -> TempDir {
    let folder = tempfile::tempdir().unwrap();
    works(folder.path(), &["keygen", "--out", "ben"]);
    fs::write(folder.path().join("contract.pdf"), "the contract").unwrap();
    folder
}

#[test]
fn encrypts_and_decrypts() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["encrypt", "contract.pdf", "--to", "ben.pub"]);
    works(
        folder,
        &[
            "decrypt",
            "contract.pdf.rope",
            "--key",
            "ben.key",
            "--out",
            "opened.pdf",
        ],
    );
    assert_eq!(
        fs::read_to_string(folder.join("opened.pdf")).unwrap(),
        "the contract"
    );
}

#[test]
fn a_damaged_file_leaves_nothing_behind() {
    let folder = folder_with_keys();
    let folder = folder.path();
    fs::write(folder.join("big"), vec![7; 300_000]).unwrap();
    works(folder, &["encrypt", "big", "--to", "ben.pub"]);
    let file = fs::read(folder.join("big.rope")).unwrap();
    fs::write(folder.join("cut.rope"), &file[..file.len() - 1]).unwrap();

    let before = fs::read_dir(folder).unwrap().count();
    let error = fails(folder, &["decrypt", "cut.rope", "--key", "ben.key"]);
    assert!(
        error.contains("damaged, altered, or locked for a different key"),
        "{error}"
    );
    assert_eq!(fs::read_dir(folder).unwrap().count(), before);
}

#[test]
fn never_replaces_files() {
    let folder = folder_with_keys();
    let folder = folder.path();
    assert!(fails(folder, &["keygen", "--out", "ben"]).contains("already exists"));
    works(folder, &["encrypt", "contract.pdf", "--to", "ben.pub"]);
    assert!(fails(folder, &["encrypt", "contract.pdf", "--to", "ben.pub"]).contains("exists"));
    let error = fails(
        folder,
        &["decrypt", "contract.pdf.rope", "--key", "ben.key"],
    );
    assert!(error.contains("already exists"), "{error}");
}

#[test]
fn explains_mistakes() {
    let folder = folder_with_keys();
    let folder = folder.path();
    let missing = fails(folder, &["encrypt", "missing.pdf", "--to", "ben.pub"]);
    assert!(missing.contains("missing.pdf"), "{missing}");
    let swapped = fails(folder, &["encrypt", "contract.pdf", "--to", "ben.key"]);
    assert!(swapped.contains("not a Ropework key"), "{swapped}");
}

#[test]
fn fingerprint_matches_the_one_shown_at_creation() {
    let folder = tempfile::tempdir().unwrap();
    let created = works(
        folder.path(),
        &["keygen", "--out", "ana", "--no-passphrase"],
    );
    let shown = works(folder.path(), &["fingerprint", "ana.pub"]);
    assert!(created.contains(shown.trim()));
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_a_private_key() {
    use std::os::unix::fs::PermissionsExt;
    let folder = folder_with_keys();
    let mode = fs::metadata(folder.path().join("ben.key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);
}

#[test]
fn checks_who_sent_a_file() {
    let folder = folder_with_keys();
    let folder = folder.path();
    for name in ["ana", "eve"] {
        works(folder, &["keygen", "--out", name, "--no-passphrase"]);
    }
    let locked = "contract.pdf.rope";
    works(
        folder,
        &[
            "encrypt",
            "contract.pdf",
            "--to",
            "ben.pub",
            "--from",
            "ana.key",
        ],
    );

    let open = |sender, out| {
        vec![
            "decrypt", locked, "--key", "ben.key", "--from", sender, "--out", out,
        ]
    };
    assert!(
        works(folder, &open("ana.pub", "opened.pdf")).contains("Signed by the owner of ana.pub")
    );
    assert!(fails(folder, &open("eve.pub", "fake.pdf")).contains("expected sender"));
    assert!(!folder.join("fake.pdf").exists());
}
