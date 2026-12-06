//! Key cards, expiry, revocation, rotation, recovery keys and plugins, through the real
//! `ropework` command.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use ropework_core::{Card, SecretKey};

fn ropework(folder: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ropework"))
        .current_dir(folder)
        .env("ROPEWORK_PASSPHRASE", "correct horse")
        .env_remove("ROPEWORK_RECOVERY")
        .args(arguments)
        .output()
        .unwrap()
}

fn works(folder: &Path, arguments: &[&str]) -> String {
    let output = ropework(folder, arguments);
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn fails(folder: &Path, arguments: &[&str]) -> String {
    let output = ropework(folder, arguments);
    assert!(!output.status.success(), "{arguments:?} should have failed");
    String::from_utf8(output.stderr).unwrap()
}

fn folder() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("note.txt"), "a note").unwrap();
    folder
}

#[test]
fn keygen_makes_a_named_card_with_an_expiry_date() {
    let folder = folder();
    let folder = folder.path();
    let made = works(
        folder,
        &[
            "keygen",
            "--out",
            "ana",
            "--name",
            "Ana Silva",
            "--expires",
            "2099-12-31",
        ],
    );
    assert!(made.contains("Name:              Ana Silva"), "{made}");
    assert!(made.contains("Expires:           2099-12-31"), "{made}");
    let shown = works(folder, &["inspect", "ana.pub"]);
    assert!(shown.contains("Key card:    Ana Silva"), "{shown}");
    assert!(shown.contains("Expires:     2099-12-31"), "{shown}");
    assert!(shown.contains("Status:      valid"), "{shown}");
    // The fingerprint is the key's, whichever way it is shown.
    let fingerprint = works(folder, &["fingerprint", "ana.pub"]);
    assert!(shown.contains(fingerprint.trim()), "{shown}");
    assert!(made.contains(fingerprint.trim()), "{made}");

    let error = fails(folder, &["keygen", "--out", "x", "--expires", "2001-01-01"]);
    assert!(error.contains("already passed"), "{error}");
    let error = fails(folder, &["keygen", "--out", "y", "--name", "a\u{1b}[2J"]);
    assert!(error.contains("control characters"), "{error}");
}

#[test]
fn expired_keys_are_refused_for_new_files_but_still_open_old_ones() {
    let folder = folder();
    let folder = folder.path();
    // A card that expired in 1970, made with the library, which takes any time.
    let key = SecretKey::generate().unwrap();
    let card = Card::new(&key, "Old", 1_000, Some(2_000)).unwrap();
    fs::write(folder.join("old.pub"), card.to_bytes()).unwrap();
    fs::write(folder.join("old.key"), key.to_bytes().unwrap()).unwrap();
    let error = fails(folder, &["encrypt", "note.txt", "--to", "old.pub"]);
    assert!(error.contains("expired on 1970-01-01"), "{error}");
    assert!(works(folder, &["inspect", "old.pub"]).contains("expired on 1970-01-01"));

    // A file made before it expired still opens.
    let file = ropework_core::encrypt(&key.public_key(), b"from before").unwrap();
    fs::write(folder.join("before.rope"), file).unwrap();
    works(folder, &["decrypt", "before.rope", "--key", "old.key"]);
    assert_eq!(fs::read(folder.join("before")).unwrap(), b"from before");
}

#[test]
fn renewing_extends_the_expiry_and_keeps_the_key() {
    let folder = folder();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana", "--expires", "30d"]);
    works(
        folder,
        &[
            "renew",
            "--key",
            "ana.key",
            "--card",
            "ana.pub",
            "--expires",
            "2y",
            "--out",
            "ana2.pub",
        ],
    );
    let old = Card::from_bytes(&fs::read(folder.join("ana.pub")).unwrap()).unwrap();
    let new = Card::from_bytes(&fs::read(folder.join("ana2.pub")).unwrap()).unwrap();
    assert_eq!(old.key(), new.key());
    assert_eq!(new.name(), Some("ana"));
    assert!(new.expires().unwrap() > old.expires().unwrap() + 600 * 86_400);

    works(folder, &["keygen", "--out", "ben", "--no-passphrase"]);
    let error = fails(
        folder,
        &[
            "renew", "--key", "ben.key", "--card", "ana.pub", "--out", "x.pub",
        ],
    );
    assert!(error.contains("is not the card for ben.key"), "{error}");
}

#[test]
fn a_revoked_key_is_refused_and_says_why() {
    let folder = folder();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana"]);
    works(
        folder,
        &[
            "revoke",
            "--key",
            "ana.key",
            "--card",
            "ana.pub",
            "--reason",
            "retired",
            "--out",
            "ana-revoked.pub",
        ],
    );
    let error = fails(folder, &["encrypt", "note.txt", "--to", "ana-revoked.pub"]);
    assert!(
        error.contains("revoked on") && error.contains("no longer used"),
        "{error}"
    );
    let shown = works(folder, &["inspect", "ana-revoked.pub"]);
    assert!(shown.contains("Status:      revoked on"), "{shown}");
    // The old card is untouched.
    works(folder, &["encrypt", "note.txt", "--to", "ana.pub"]);
}

#[test]
fn a_revocation_made_in_advance_can_be_added_later() {
    let folder = folder();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana"]);
    let saved = works(
        folder,
        &[
            "revoke",
            "--key",
            "ana.key",
            "--reason",
            "compromised",
            "--out",
            "ana.revocation",
        ],
    );
    assert!(saved.contains("cat ana.revocation >> KEY.pub"), "{saved}");
    let shown = works(folder, &["inspect", "ana.revocation"]);
    assert!(shown.contains("not yet added to a key card"), "{shown}");
    let error = fails(folder, &["encrypt", "note.txt", "--to", "ana.revocation"]);
    assert!(error.contains("a revocation on its own"), "{error}");

    // Later, with the key lost: append it to the card.
    let card = [
        fs::read(folder.join("ana.pub")).unwrap(),
        fs::read(folder.join("ana.revocation")).unwrap(),
    ]
    .concat();
    fs::write(folder.join("ana.pub"), card).unwrap();
    let error = fails(folder, &["encrypt", "note.txt", "--to", "ana.pub"]);
    assert!(
        error.contains("someone else may have the private key"),
        "{error}"
    );
}

#[test]
fn signatures_from_a_compromised_key_are_refused() {
    let folder = folder();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana"]);
    works(folder, &["keygen", "--out", "ben"]);
    works(
        folder,
        &[
            "encrypt", "note.txt", "--to", "ben.pub", "--from", "ana.key",
        ],
    );
    works(
        folder,
        &[
            "revoke",
            "--key",
            "ana.key",
            "--card",
            "ana.pub",
            "--reason",
            "compromised",
            "--out",
            "ana-bad.pub",
        ],
    );
    let error = fails(
        folder,
        &[
            "decrypt",
            "note.txt.rope",
            "--key",
            "ben.key",
            "--from",
            "ana-bad.pub",
            "--out",
            "opened.txt",
        ],
    );
    assert!(error.contains("signatures can't be trusted"), "{error}");
    assert!(!folder.join("opened.txt").exists());
}

#[test]
fn rotating_makes_a_new_key_and_points_the_old_card_to_it() {
    let folder = folder();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "ana", "--name", "Ana Silva"]);
    works(folder, &["keygen", "--out", "ben"]);
    // A file for the old key, from before the rotation.
    works(
        folder,
        &[
            "encrypt", "note.txt", "--to", "ana.pub", "--from", "ben.key",
        ],
    );
    let rotated = works(
        folder,
        &[
            "rotate",
            "--key",
            "ana.key",
            "--card",
            "ana.pub",
            "--out",
            "ana-2027",
            "--expires",
            "1y",
        ],
    );
    assert!(rotated.contains("ana-2027.replaces.pub"), "{rotated}");
    let new_fingerprint = works(folder, &["fingerprint", "ana-2027.pub"]);

    // The old card now says which key replaced it.
    let error = fails(
        folder,
        &["encrypt", "note.txt", "--to", "ana-2027.replaces.pub"],
    );
    assert!(error.contains(new_fingerprint.trim()), "{error}");
    let shown = works(folder, &["inspect", "ana-2027.replaces.pub"]);
    assert!(shown.contains(new_fingerprint.trim()), "{shown}");
    let card = Card::from_bytes(&fs::read(folder.join("ana-2027.pub")).unwrap()).unwrap();
    assert_eq!(card.name(), Some("Ana Silva"));

    // The new key works, and the old one still opens old files.
    works(
        folder,
        &[
            "encrypt",
            "note.txt",
            "--to",
            "ana-2027.pub",
            "--out",
            "new.rope",
        ],
    );
    works(
        folder,
        &[
            "decrypt",
            "new.rope",
            "--key",
            "ana-2027.key",
            "--out",
            "new.txt",
        ],
    );
    works(
        folder,
        &[
            "decrypt",
            "note.txt.rope",
            "--key",
            "ana.key",
            "--out",
            "old.txt",
        ],
    );
    assert_eq!(fs::read(folder.join("old.txt")).unwrap(), b"a note");
}

#[test]
fn the_right_key_is_found_among_several() {
    let folder = folder();
    let folder = folder.path();
    for name in ["work", "home", "old"] {
        works(folder, &["keygen", "--out", name]);
    }
    works(folder, &["encrypt", "note.txt", "--to", "home.pub"]);
    let shown = works(
        folder,
        &[
            "inspect",
            "note.txt.rope",
            "--key",
            "work.key",
            "--key",
            "home.key",
        ],
    );
    assert!(shown.contains("Recipients: 1"), "{shown}");
    assert!(shown.contains("Opens with: home.key"), "{shown}");
    let shown = works(folder, &["inspect", "note.txt.rope", "--key", "old.key"]);
    assert!(shown.contains("none of the keys given"), "{shown}");
    let opened = works(
        folder,
        &[
            "decrypt",
            "note.txt.rope",
            "--key",
            "work.key",
            "--key",
            "home.key",
            "--out",
            "opened.txt",
        ],
    );
    assert!(opened.contains("Opened with home.key"), "{opened}");
}

#[test]
fn recovery_keys_can_open_every_file() {
    let folder = folder();
    let folder = folder.path();
    for name in ["ana", "ben", "company"] {
        works(folder, &["keygen", "--out", name]);
    }
    let said = works(
        folder,
        &[
            "encrypt",
            "note.txt",
            "--to",
            "ana.pub",
            "--recovery",
            "company.pub",
        ],
    );
    assert!(said.contains("Recovery key can also open it"), "{said}");
    works(
        folder,
        &[
            "decrypt",
            "note.txt.rope",
            "--key",
            "company.key",
            "--out",
            "a.txt",
        ],
    );

    // From the environment, as an organisation would set it for everyone.
    let output = Command::new(env!("CARGO_BIN_EXE_ropework"))
        .current_dir(folder)
        .env("ROPEWORK_PASSPHRASE", "correct horse")
        .env("ROPEWORK_RECOVERY", "company.pub")
        .args(["encrypt", "note.txt", "--to", "ben.pub", "--out", "b.rope"])
        .output()
        .unwrap();
    assert!(output.status.success());
    works(
        folder,
        &[
            "decrypt",
            "b.rope",
            "--key",
            "company.key",
            "--out",
            "b.txt",
        ],
    );
    let shown = works(folder, &["inspect", "b.rope"]);
    assert!(shown.contains("Recipients: 2"), "{shown}");
    // A recovery key that is also a recipient isn't added twice.
    works(
        folder,
        &[
            "encrypt",
            "note.txt",
            "--to",
            "company.pub",
            "--recovery",
            "company.pub",
            "--out",
            "c.rope",
        ],
    );
    assert!(works(folder, &["inspect", "c.rope"]).contains("Recipients: 1"));
}

#[test]
fn private_keys_say_how_they_are_protected() {
    let folder = folder();
    let folder = folder.path();
    works(folder, &["keygen", "--out", "a"]);
    works(folder, &["keygen", "--out", "b", "--no-passphrase"]);
    assert!(works(folder, &["inspect", "a.key"]).contains("locked with a passphrase"));
    assert!(works(folder, &["inspect", "b.key"]).contains("NOT protected"));
    works(folder, &["lock", "b.key", "--out", "b2.key"]);
    assert!(works(folder, &["inspect", "b2.key"]).contains("locked with a passphrase"));
    let error = fails(
        folder,
        &[
            "keygen",
            "--out",
            "c",
            "--no-passphrase",
            "--lock-with",
            "x",
        ],
    );
    assert!(error.contains("cannot be used with"), "{error}");
}

#[test]
fn a_missing_plugin_is_explained() {
    let folder = folder();
    let folder = folder.path();
    let error = fails(
        folder,
        &["keygen", "--out", "a", "--lock-with", "no-such-thing:id"],
    );
    assert!(
        error.contains("ropework-plugin-no-such-thing isn't installed"),
        "{error}"
    );
    assert!(!folder.join("a.key").exists() && !folder.join("a.pub").exists());
    let error = fails(folder, &["keygen", "--out", "a", "--lock-with", "../evil"]);
    assert!(error.contains("plugin names use only"), "{error}");
}

/// A stand-in for a key service: keeps each key in a file in $VAULT, named by the argument.
#[cfg(unix)]
const TEST_PLUGIN: &str = r#"#!/bin/sh
read -r line
case "$1" in
  wrap) printf '%s\n' "$line" > "$VAULT/$2" && echo aGFuZGxl ;;
  unwrap) [ "$line" = aGFuZGxl ] && cat "$VAULT/$2" ;;
  *) exit 2 ;;
esac
"#;

#[cfg(unix)]
#[test]
fn a_plugin_can_hold_the_key_to_a_private_key() {
    use std::os::unix::fs::PermissionsExt;

    let folder = folder();
    let folder = folder.path();
    let (bin, vault) = (folder.join("bin"), folder.join("vault"));
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&vault).unwrap();
    let plugin = bin.join("ropework-plugin-test");
    fs::write(&plugin, TEST_PLUGIN).unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ropework"))
            .current_dir(folder)
            .env("PATH", &path)
            .env("VAULT", &vault)
            .env_remove("ROPEWORK_PASSPHRASE")
            .args(arguments)
            .output()
            .unwrap()
    };
    let ok = |output: Output| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    ok(run(&[
        "keygen",
        "--out",
        "ana",
        "--lock-with",
        "test:key-1",
    ]));
    assert!(vault.join("key-1").exists());
    let shown = ok(run(&["inspect", "ana.key"]));
    assert!(shown.contains("locked by the plugin test"), "{shown}");
    assert!(shown.contains("Plugin argument: key-1"), "{shown}");
    ok(run(&["encrypt", "note.txt", "--to", "ana.pub"]));
    ok(run(&[
        "decrypt",
        "note.txt.rope",
        "--key",
        "ana.key",
        "--out",
        "n.txt",
    ]));
    assert_eq!(fs::read(folder.join("n.txt")).unwrap(), b"a note");

    // If the service gives back a different key, the private key doesn't open.
    fs::write(
        vault.join("key-1"),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    )
    .unwrap();
    let output = run(&[
        "decrypt",
        "note.txt.rope",
        "--key",
        "ana.key",
        "--out",
        "m.txt",
    ]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("plugin gave back the wrong key"), "{error}");

    // If the service refuses, the plugin's exit status is reported.
    fs::remove_file(vault.join("key-1")).unwrap();
    let output = run(&[
        "decrypt",
        "note.txt.rope",
        "--key",
        "ana.key",
        "--out",
        "m.txt",
    ]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("ropework-plugin-test unwrap failed"),
        "{error}"
    );
}
