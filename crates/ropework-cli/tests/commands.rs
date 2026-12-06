//! Runs the real `ropework` command.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn ropework(folder: &Path, arguments: &[&str]) -> Output {
    ropework_with(folder, "correct horse", arguments)
}

fn ropework_with(folder: &Path, passphrase: &str, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ropework"))
        .current_dir(folder)
        .env("ROPEWORK_PASSPHRASE", passphrase)
        .args(arguments)
        .output()
        .unwrap()
}

/// Runs with `input` on standard input. No passphrase in the environment.
fn piped(folder: &Path, arguments: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ropework"))
        .current_dir(folder)
        .env_remove("ROPEWORK_PASSPHRASE")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    output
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

#[test]
fn shows_its_name_and_version() {
    let folder = tempfile::tempdir().unwrap();
    let version = works(folder.path(), &["--version"]);
    assert_eq!(
        version.trim(),
        format!("ropework {}", env!("CARGO_PKG_VERSION"))
    );
    let help = works(folder.path(), &["--help"]);
    for command in ["keygen", "encrypt", "decrypt", "fingerprint"] {
        assert!(help.contains(command), "{help}");
    }
}

#[test]
fn a_wrong_passphrase_is_refused() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["encrypt", "contract.pdf", "--to", "ben.pub"]);
    let output = ropework_with(
        folder,
        "wrong horse",
        &[
            "decrypt",
            "contract.pdf.rope",
            "--key",
            "ben.key",
            "--out",
            "x.pdf",
        ],
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("wrong passphrase"));
    assert!(!folder.join("x.pdf").exists());
}

#[test]
fn asks_where_to_save_a_file_without_the_rope_ending() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(
        folder,
        &[
            "encrypt",
            "contract.pdf",
            "--to",
            "ben.pub",
            "--out",
            "locked.bin",
        ],
    );
    let error = fails(folder, &["decrypt", "locked.bin", "--key", "ben.key"]);
    assert!(error.contains("--out"), "{error}");
    works(
        folder,
        &[
            "decrypt",
            "locked.bin",
            "--key",
            "ben.key",
            "--out",
            "opened.pdf",
        ],
    );
    assert_eq!(
        fs::read(folder.join("opened.pdf")).unwrap(),
        b"the contract"
    );
}

#[test]
fn an_unsigned_file_fails_when_a_sender_is_expected() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana", "--no-passphrase"]);
    works(folder, &["encrypt", "contract.pdf", "--to", "ben.pub"]);
    let error = fails(
        folder,
        &[
            "decrypt",
            "contract.pdf.rope",
            "--key",
            "ben.key",
            "--from",
            "ana.pub",
            "--out",
            "opened.pdf",
        ],
    );
    assert!(error.contains("expected sender"), "{error}");
    assert!(!folder.join("opened.pdf").exists());
}

#[test]
fn signs_with_a_passphrase_protected_key() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana", "--no-passphrase"]);
    // ben.key is protected; the passphrase comes from ROPEWORK_PASSPHRASE.
    works(
        folder,
        &[
            "encrypt",
            "contract.pdf",
            "--to",
            "ana.pub",
            "--from",
            "ben.key",
        ],
    );
    let shown = works(
        folder,
        &[
            "decrypt",
            "contract.pdf.rope",
            "--key",
            "ana.key",
            "--from",
            "ben.pub",
            "--out",
            "opened.pdf",
        ],
    );
    assert!(shown.contains("Signed by the owner of ben.pub"), "{shown}");
}

#[test]
fn large_signed_files_round_trip() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana", "--no-passphrase"]);
    let original: Vec<u8> = (0..400_000u32).map(|i| (i * 7 + i / 300) as u8).collect();
    fs::write(folder.join("big.bin"), &original).unwrap();
    works(
        folder,
        &["encrypt", "big.bin", "--to", "ben.pub", "--from", "ana.key"],
    );
    fs::remove_file(folder.join("big.bin")).unwrap();
    works(
        folder,
        &[
            "decrypt",
            "big.bin.rope",
            "--key",
            "ben.key",
            "--from",
            "ana.pub",
        ],
    );
    assert_eq!(fs::read(folder.join("big.bin")).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn encrypted_and_decrypted_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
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
    for name in ["contract.pdf.rope", "opened.pdf", "ben.key"] {
        let mode = fs::metadata(folder.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{name} is readable by others");
    }
}

#[test]
fn a_damaged_key_file_is_explained() {
    let folder = folder_with_keys();
    let folder = folder.path();
    let mut public = fs::read(folder.join("ben.pub")).unwrap();
    public.truncate(public.len() / 2);
    fs::write(folder.join("half.pub"), public).unwrap();
    let error = fails(folder, &["encrypt", "contract.pdf", "--to", "half.pub"]);
    assert!(error.contains("not a Ropework key"), "{error}");
}

#[test]
fn encrypts_for_several_people() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana"]);
    works(folder, &["keygen", "--out", "cleo"]);
    works(
        folder,
        &[
            "encrypt",
            "contract.pdf",
            "--to",
            "ben.pub",
            "--to",
            "ana.pub",
        ],
    );
    for (person, out) in [("ben", "for-ben.pdf"), ("ana", "for-ana.pdf")] {
        let key = format!("{person}.key");
        works(
            folder,
            &["decrypt", "contract.pdf.rope", "--key", &key, "--out", out],
        );
        assert_eq!(fs::read(folder.join(out)).unwrap(), b"the contract");
    }
    let error = fails(
        folder,
        &[
            "decrypt",
            "contract.pdf.rope",
            "--key",
            "cleo.key",
            "--out",
            "x.pdf",
        ],
    );
    assert!(error.contains("locked for a different key"), "{error}");
}

#[test]
fn works_in_a_pipe() {
    let folder = folder_with_keys();
    let folder = folder.path();
    fs::write(folder.join("pass"), "correct horse\n").unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();

    let locked = piped(folder, &["encrypt", "-", "--to", "ben.pub"], &data);
    assert!(
        locked.status.success(),
        "{}",
        String::from_utf8_lossy(&locked.stderr)
    );
    assert!(String::from_utf8_lossy(&locked.stderr).contains("standard output"));
    assert!(locked.stdout.starts_with(b"ROPEWORK\x00\x04"));

    let arguments = [
        "decrypt",
        "-",
        "--key",
        "ben.key",
        "--passphrase-file",
        "pass",
    ];
    let opened = piped(folder, &arguments, &locked.stdout);
    assert!(
        opened.status.success(),
        "{}",
        String::from_utf8_lossy(&opened.stderr)
    );
    assert_eq!(opened.stdout, data);

    // A damaged file fails, and says to throw away what was written.
    let mut damaged = locked.stdout.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let refused = piped(folder, &arguments, &damaged);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Throw away"));
}

#[test]
fn reads_the_passphrase_from_a_file() {
    let folder = folder_with_keys();
    let folder = folder.path();
    works(folder, &["encrypt", "contract.pdf", "--to", "ben.pub"]);
    fs::write(folder.join("right"), "correct horse\n").unwrap();
    fs::write(folder.join("wrong"), "wrong horse\n").unwrap();
    let decrypt = |file: &str, out: &str| {
        piped(
            folder,
            &[
                "decrypt",
                "contract.pdf.rope",
                "--key",
                "ben.key",
                "--passphrase-file",
                file,
                "--out",
                out,
            ],
            b"",
        )
    };
    let refused = decrypt("wrong", "x.pdf");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("wrong passphrase"));
    assert!(decrypt("right", "opened.pdf").status.success());
    assert_eq!(
        fs::read(folder.join("opened.pdf")).unwrap(),
        b"the contract"
    );
}

#[test]
fn opens_files_from_version_0_3() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ropework-core/tests/v3");
    for name in ["ben.key", "ana.pub", "signed.rope"] {
        fs::copy(fixtures.join(name), folder.join(name)).unwrap();
    }
    let shown = works(
        folder,
        &[
            "decrypt",
            "signed.rope",
            "--key",
            "ben.key",
            "--from",
            "ana.pub",
        ],
    );
    assert!(shown.contains("Signed by the owner of ana.pub"), "{shown}");
    let expected = fs::read(fixtures.join("message.txt")).unwrap();
    assert_eq!(fs::read(folder.join("signed")).unwrap(), expected);
}
