//! The `ropework` command.
#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use ropework_core::{
    Card, Hold, PluginLock, PublicKey, Reason, SecretKey, Status, decrypt_stream_any,
    decrypt_verified_any, encrypt_stream, find_key, inspect, is_revocation, revoke,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

mod dates;
mod plugin;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Experimental file encryption designed to survive any one of its algorithms breaking.
///
/// Not proven and not audited. Don't protect real sensitive files with it.
#[derive(Parser)]
#[command(name = "ropework", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Read the passphrase from the first line of this file, instead of asking for it
    #[arg(long, global = true, value_name = "PATH")]
    passphrase_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Create a key pair: NAME.pub to share, and NAME.key to keep private
    Keygen {
        /// Name for the two key files
        #[arg(long, value_name = "NAME")]
        out: PathBuf,
        /// Your name, as others will see it on your key card [default: NAME]
        #[arg(long, value_name = "TEXT")]
        name: Option<String>,
        #[command(flatten)]
        expiry: Expiry,
        #[command(flatten)]
        lock: Lock,
    },
    /// Encrypt a file for one or more people
    Encrypt {
        /// The file to encrypt, or - to read from standard input
        file: PathBuf,
        /// A recipient's public key file. Repeat it for more recipients, and include your
        /// own key to be able to open the file yourself
        #[arg(long, value_name = "KEY.pub", required = true)]
        to: Vec<PathBuf>,
        /// A recovery key that can also open the file, such as your organisation's. Keys
        /// listed in the ROPEWORK_RECOVERY environment variable are added too
        #[arg(long, value_name = "KEY.pub")]
        recovery: Vec<PathBuf>,
        /// Your private key file, to sign the file so the recipients can check it's from you
        #[arg(long, value_name = "KEY.key")]
        from: Option<PathBuf>,
        /// Where to save the result, or - for standard output [default: FILE.rope]
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Open a file that was encrypted for you
    Decrypt {
        /// The file to decrypt, or - to read from standard input
        file: PathBuf,
        /// Your private key file. Repeat it to try several keys
        #[arg(long, value_name = "KEY.key", required = true)]
        key: Vec<PathBuf>,
        /// The sender's public key file. Opens the file only if they signed it
        #[arg(long, value_name = "KEY.pub")]
        from: Option<PathBuf>,
        /// Where to save the result, or - for standard output [default: FILE without .rope]
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Describe an encrypted file or a key file, without opening it
    Inspect {
        /// An encrypted file, a public key card, a private key or a revocation
        path: PathBuf,
        /// Private key files to try: shows which one opens an encrypted file
        #[arg(long, value_name = "KEY.key")]
        key: Vec<PathBuf>,
    },
    /// Show a public key's fingerprint, to check that it's really someone's
    Fingerprint {
        #[arg(value_name = "KEY.pub")]
        key: PathBuf,
    },
    /// Make a new card for your key with a later expiry date, keeping the same key
    Renew {
        /// Your private key file
        #[arg(long, value_name = "KEY.key")]
        key: PathBuf,
        /// Your current key card, for its name
        #[arg(long, value_name = "KEY.pub")]
        card: PathBuf,
        #[command(flatten)]
        expiry: Expiry,
        /// Where to save the new card
        #[arg(long, value_name = "NEW.pub")]
        out: PathBuf,
    },
    /// Say that your key must no longer be used. Signed by the key, so only you can do it
    Revoke {
        /// Your private key file
        #[arg(long, value_name = "KEY.key")]
        key: PathBuf,
        /// Why it is being revoked
        #[arg(long)]
        reason: RevokeReason,
        /// For --reason replaced: the new key's card
        #[arg(long, value_name = "NEW.pub")]
        replaced_by: Option<PathBuf>,
        /// Your key card. The result is the card with the revocation added, to send to
        /// everyone who has it. Without --card, the revocation is saved on its own, to keep
        /// somewhere safe in case the key is lost
        #[arg(long, value_name = "KEY.pub")]
        card: Option<PathBuf>,
        /// Where to save the result
        #[arg(long)]
        out: PathBuf,
    },
    /// Replace your key with a new one, and revoke the old one as replaced
    Rotate {
        /// Your current private key file. Keep it afterwards, to open older files
        #[arg(long, value_name = "OLD.key")]
        key: PathBuf,
        /// Your current key card
        #[arg(long, value_name = "OLD.pub")]
        card: PathBuf,
        /// Name for the new key files: NEW.pub and NEW.key. The old card, revoked, is saved
        /// as NEW.replaces.pub
        #[arg(long, value_name = "NEW")]
        out: PathBuf,
        #[command(flatten)]
        expiry: Expiry,
        #[command(flatten)]
        lock: Lock,
    },
    /// Save a private key with different protection: a new passphrase, a plugin, or none
    Lock {
        /// The private key file
        #[arg(value_name = "KEY.key")]
        key: PathBuf,
        /// Where to save the newly protected key
        #[arg(long, value_name = "NEW.key")]
        out: PathBuf,
        #[command(flatten)]
        lock: Lock,
    },
}

#[derive(clap::Args)]
struct Expiry {
    /// When the key stops being valid for new files: a date like 2027-06-30, a time like
    /// 90d, 12w, 6m or 2y, or never
    #[arg(long, value_name = "WHEN", default_value = "never")]
    expires: String,
}

#[derive(clap::Args)]
// An explicit id: the default, "Lock", clashes with the group clap makes for the `lock`
// command's own arguments.
#[group(id = "protection", multiple = false)]
struct Lock {
    /// Save the private key without a passphrase
    #[arg(long)]
    no_passphrase: bool,
    /// Lock the private key with a plugin instead of a passphrase, such as
    /// aws-kms:alias/ropework or yubikey. Runs the program ropework-plugin-PLUGIN
    #[arg(long, value_name = "PLUGIN[:ARGUMENT]")]
    lock_with: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum RevokeReason {
    /// Someone else may have the private key
    Compromised,
    /// You made a new key to use instead (give --replaced-by)
    Replaced,
    /// You stopped using the key
    Retired,
}

impl From<RevokeReason> for Reason {
    fn from(reason: RevokeReason) -> Self {
        match reason {
            RevokeReason::Compromised => Reason::Compromised,
            RevokeReason::Replaced => Reason::Replaced,
            RevokeReason::Retired => Reason::Retired,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command, cli.passphrase_file.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `-` means standard input or output.
fn is_std(path: &Path) -> bool {
    path.as_os_str() == "-"
}

fn run(command: Command, passphrase_file: Option<&Path>) -> Result<()> {
    let passphrases = Passphrases(passphrase_file);
    match command {
        Command::Keygen {
            out,
            name,
            expiry,
            lock,
        } => {
            let name = match name {
                Some(name) => name,
                None => out.file_name().unwrap_or_default().to_string_lossy().into(),
            };
            keygen(&out, &name, &expiry, &lock, &passphrases).map(drop)
        }
        Command::Encrypt {
            file,
            to,
            recovery,
            from,
            out,
        } => {
            let mut recipients = Vec::new();
            for path in &to {
                recipients.push(usable_key(path)?);
            }
            let mut recovery_paths = recovery;
            if let Some(list) = std::env::var_os("ROPEWORK_RECOVERY") {
                recovery_paths
                    .extend(std::env::split_paths(&list).filter(|p| !p.as_os_str().is_empty()));
            }
            let mut recovery_keys = Vec::new();
            for path in &recovery_paths {
                let key = usable_key(path)?;
                if !recipients.contains(&key) && !recovery_keys.contains(&key) {
                    recovery_keys.push(key);
                }
            }
            let out = match out {
                Some(out) => out,
                None if is_std(&file) => PathBuf::from("-"),
                None => with_suffix(&file, ".rope"),
            };
            let input = open(&file)?;
            // Checked early, so nobody types a passphrase for nothing.
            refuse_to_replace(&out)?;
            let sender = from
                .as_deref()
                .map(|path| read_secret_key(path, &passphrases))
                .transpose()?;
            let everyone: Vec<&PublicKey> = recipients.iter().chain(&recovery_keys).collect();
            save(&out, |output| {
                Ok(encrypt_stream(&everyone, sender.as_ref(), input, output)?)
            })?;
            say(&out, &format!("Encrypted: {}", shown(&out)));
            for key in &recovery_keys {
                say(
                    &out,
                    &format!("Recovery key can also open it: {}", key.fingerprint()),
                );
            }
            Ok(())
        }
        Command::Decrypt {
            file,
            key,
            from,
            out,
        } => {
            let out = match out {
                Some(out) => out,
                None if is_std(&file) => PathBuf::from("-"),
                None if file.extension().is_some_and(|e| e == "rope") => file.with_extension(""),
                None => return Err("choose where to save the result with --out".into()),
            };
            let input = open(&file)?;
            refuse_to_replace(&out)?;
            let sender = from.as_deref().map(read_card).transpose()?;
            let mut notes = Vec::new();
            if let (Some(path), Some(card)) = (&from, &sender) {
                notes.extend(sender_note(path, card)?);
            }
            let keys = key
                .iter()
                .map(|path| read_secret_key(path, &passphrases))
                .collect::<Result<Vec<_>>>()?;
            let keys: Vec<&SecretKey> = keys.iter().collect();
            let sender = sender.as_ref().map(Card::key);
            let opened = save(&out, |output| {
                if sender.is_none() || !is_std(&out) {
                    return Ok(decrypt_stream_any(&keys, sender, input, output)?);
                }
                // What reaches standard output can't be taken back, and a signature can only
                // be checked at the end. Hold the data in a temporary file, which the system
                // removes when it is closed, and pass it on only once the sender is checked.
                Ok(decrypt_verified_any(
                    &keys,
                    sender,
                    input,
                    output,
                    Hold::TemporaryFile,
                )?)
            })?;
            say(&out, &format!("Decrypted: {}", shown(&out)));
            if key.len() > 1 {
                say(&out, &format!("Opened with {}", key[opened.key].display()));
            }
            match from {
                Some(from) => say(&out, &format!("Signed by the owner of {}", from.display())),
                None if opened.signed => {
                    say(&out, "Sender not checked. To check, add --from KEY.pub")
                }
                None => say(&out, "Not signed, so anyone could have sent it"),
            }
            notes.iter().for_each(|note| say(&out, note));
            Ok(())
        }
        Command::Inspect { path, key } => inspect_path(&path, &key, &passphrases),
        Command::Fingerprint { key } => {
            println!("{}", read_card(&key)?.key().fingerprint());
            Ok(())
        }
        Command::Renew {
            key,
            card,
            expiry,
            out,
        } => {
            refuse_to_replace(&out)?;
            let old = read_card(&card)?;
            let secret = read_secret_key(&key, &passphrases)?;
            check_pair(&key, &secret, &card, &old)?;
            if let Status::Revoked(_) = old.status(dates::now()) {
                return Err(describe(
                    &card,
                    "this key was revoked, so it can't be renewed",
                ));
            }
            let now = dates::now();
            let expires = dates::parse_expiry(&expiry.expires, now)?;
            let name = old.name().unwrap_or_default();
            let renewed = Card::new(&secret, name, now, expires)?;
            save(&out, |output| Ok(output.write_all(&renewed.to_bytes())?))?;
            println!("Saved: {}", out.display());
            println!("Expires: {}", expires.map_or("never".into(), dates::show));
            println!("Send it to everyone who encrypts files for you. The key is unchanged.");
            Ok(())
        }
        Command::Revoke {
            key,
            reason,
            replaced_by,
            card,
            out,
        } => {
            refuse_to_replace(&out)?;
            let reason = Reason::from(reason);
            if (reason == Reason::Replaced) != replaced_by.is_some() {
                return Err(
                    "give --replaced-by NEW.pub with --reason replaced, and only then".into(),
                );
            }
            let successor = replaced_by.as_deref().map(read_card).transpose()?;
            let card = card
                .map(|path| read_card(&path).map(|c| (path, c)))
                .transpose()?;
            let secret = read_secret_key(&key, &passphrases)?;
            if let Some((path, card)) = &card {
                check_pair(&key, &secret, path, card)?;
            }
            let statement = revoke(
                &secret,
                dates::now(),
                reason,
                successor.as_ref().map(Card::key),
            )?;
            match card {
                Some((_, mut card)) => {
                    card.add_revocation(&statement)?;
                    save(&out, |output| Ok(output.write_all(&card.to_bytes())?))?;
                    println!("Saved the revoked card: {}", out.display());
                    println!("Send it to everyone who has your old card.");
                }
                None => {
                    save(&out, |output| Ok(output.write_all(&statement)?))?;
                    println!("Saved the revocation: {}", out.display());
                    println!("To use it, add it to the end of your key card, then send the card:");
                    println!("    cat {} >> KEY.pub", out.display());
                }
            }
            Ok(())
        }
        Command::Rotate {
            key,
            card,
            out,
            expiry,
            lock,
        } => {
            let revoked_path = with_suffix(&out, ".replaces.pub");
            refuse_to_replace(&revoked_path)?;
            let mut old_card = read_card(&card)?;
            let old_key = read_secret_key(&key, &passphrases)?;
            check_pair(&key, &old_key, &card, &old_card)?;
            let name = old_card.name().unwrap_or_default().to_string();
            let new_key = keygen(&out, &name, &expiry, &lock, &passphrases)?;
            let statement = revoke(
                &old_key,
                dates::now(),
                Reason::Replaced,
                Some(&new_key.public_key()),
            )?;
            old_card.add_revocation(&statement)?;
            save(&revoked_path, |output| {
                Ok(output.write_all(&old_card.to_bytes())?)
            })?;
            println!("Old card, revoked: {}", revoked_path.display());
            println!(
                "Send {} and {} to everyone who encrypts files for you.",
                with_suffix(&out, ".pub").display(),
                revoked_path.display()
            );
            println!("Keep {} to open files sent to the old key.", key.display());
            Ok(())
        }
        Command::Lock { key, out, lock } => {
            refuse_to_replace(&out)?;
            let secret = read_secret_key(&key, &passphrases)?;
            let bytes = protect(&secret, &lock, &passphrases)?;
            save(&out, |output| Ok(output.write_all(&bytes)?))?;
            println!("Saved: {}", out.display());
            println!(
                "{} still works. Delete it once you've checked the new file.",
                key.display()
            );
            Ok(())
        }
    }
}

/// A recipient's key, if its card hasn't expired or been revoked.
fn usable_key(path: &Path) -> Result<PublicKey> {
    let card = read_card(path)?;
    match card.status(dates::now()) {
        Status::Valid => Ok(card.key().clone()),
        Status::Expired(at) => Err(describe(
            path,
            format!(
                "this key expired on {}. Ask its owner for a renewed card",
                dates::show(at)
            ),
        )),
        Status::Revoked(revocation) => {
            let mut message = format!(
                "this key was revoked on {} ({}).",
                dates::show(revocation.time),
                reason_text(revocation.reason)
            );
            if let Some(successor) = revocation.successor {
                message += &format!(
                    " Its owner now uses the key with fingerprint {}",
                    fingerprint_text(&successor)
                );
            } else {
                message += " Ask its owner for their new key";
            }
            Err(describe(path, message))
        }
    }
}

/// What to say about the sender's card, or an error if its signatures can't be trusted.
fn sender_note(path: &Path, card: &Card) -> Result<Option<String>> {
    Ok(match card.status(dates::now()) {
        Status::Valid => None,
        Status::Revoked(revocation) if revocation.reason == Reason::Compromised => {
            return Err(describe(
                path,
                format!(
                    "this key was revoked on {} because someone else may have it, so its \
                     signatures can't be trusted",
                    dates::show(revocation.time)
                ),
            ));
        }
        Status::Revoked(revocation) => Some(format!(
            "Note: {} was revoked on {} ({}). The file may have been signed before that",
            path.display(),
            dates::show(revocation.time),
            reason_text(revocation.reason)
        )),
        Status::Expired(at) => Some(format!(
            "Note: {} expired on {}. The file may have been signed before that",
            path.display(),
            dates::show(at)
        )),
    })
}

fn reason_text(reason: Reason) -> &'static str {
    match reason {
        Reason::Compromised => "someone else may have the private key",
        Reason::Replaced => "replaced by a new key",
        Reason::Retired => "no longer used",
    }
}

fn fingerprint_text(bytes: &[u8; 32]) -> String {
    let groups = bytes.chunks(2).map(|p| format!("{:02x}{:02x}", p[0], p[1]));
    groups.collect::<Vec<_>>().join(" ")
}

/// Refuse to go on if a private key and a card belong to different keys.
fn check_pair(key_path: &Path, key: &SecretKey, card_path: &Path, card: &Card) -> Result<()> {
    if card.key() != &key.public_key() {
        return Err(format!(
            "{} is not the card for {}",
            card_path.display(),
            key_path.display()
        )
        .into());
    }
    Ok(())
}

fn inspect_path(path: &Path, keys: &[PathBuf], passphrases: &Passphrases) -> Result<()> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| describe(path, e))?);
    let starts = |prefix: &[u8]| bytes.starts_with(prefix);
    if starts(b"ROPEWORK") {
        let info = inspect(bytes.as_slice()).map_err(|_| describe(path, "not a Ropework file"))?;
        println!("Encrypted file, format {}", info.version);
        println!(
            "Recipients: {} (who they are isn't recorded)",
            info.recipients
        );
        println!(
            "Signed:     {}",
            match info.signed {
                true => "says so; decrypt with --from KEY.pub to check who signed it",
                false => "no",
            }
        );
        if !keys.is_empty() {
            let secrets = keys
                .iter()
                .map(|k| read_secret_key(k, passphrases))
                .collect::<Result<Vec<_>>>()?;
            let secrets: Vec<&SecretKey> = secrets.iter().collect();
            match find_key(&secrets, bytes.as_slice())? {
                Some(found) => println!("Opens with: {}", keys[found].display()),
                None => println!("Opens with: none of the keys given"),
            }
        }
    } else if starts(b"ROPEWPUB") {
        let card = read_card(path)?;
        match card.name() {
            Some(name) => println!("Key card:    {name}"),
            None => println!("Public key from Ropework 0.4 or earlier, with no name or dates"),
        }
        println!("Fingerprint: {}", card.key().fingerprint());
        if let Some(created) = card.created() {
            println!("Created:     {}", dates::show(created));
            println!(
                "Expires:     {}",
                card.expires().map_or("never".into(), dates::show)
            );
        }
        let status = match card.status(dates::now()) {
            Status::Valid => "valid".to_string(),
            Status::Expired(at) => format!("expired on {}", dates::show(at)),
            Status::Revoked(r) => {
                let mut text = format!(
                    "revoked on {}: {}",
                    dates::show(r.time),
                    reason_text(r.reason)
                );
                if let Some(successor) = r.successor {
                    text += &format!("\n             new key: {}", fingerprint_text(&successor));
                }
                text
            }
        };
        println!("Status:      {status}");
    } else if is_revocation(&bytes) {
        println!("Revocation, not yet added to a key card. To use it:");
        println!("    cat {} >> KEY.pub", path.display());
    } else if SecretKey::is_protected(&bytes) {
        println!("Private key, locked with a passphrase");
    } else if SecretKey::is_plugin_locked(&bytes) {
        let lock = PluginLock::from_bytes(&bytes).map_err(|e| describe(path, e))?;
        println!("Private key, locked by the plugin {}", lock.plugin);
        if !lock.argument.is_empty() {
            println!("Plugin argument: {}", lock.argument);
        }
    } else if starts(b"ROPEWSEC") {
        println!("Private key, NOT protected. Anyone who copies this file can use it.");
        println!(
            "To protect it: ropework lock {} --out NEW.key",
            path.display()
        );
    } else {
        return Err(describe(path, "not a Ropework file or key"));
    }
    Ok(())
}

/// Tell the person what happened, on standard error if the data went to standard output.
fn say(out: &Path, message: &str) {
    if is_std(out) {
        eprintln!("{message}");
    } else {
        println!("{message}");
    }
}

fn shown(path: &Path) -> String {
    match is_std(path) {
        true => "standard output".into(),
        false => path.display().to_string(),
    }
}

/// Create a key and its card, save them as NAME.key and NAME.pub, and return the key.
fn keygen(
    out: &Path,
    name: &str,
    expiry: &Expiry,
    lock: &Lock,
    passphrases: &Passphrases,
) -> Result<SecretKey> {
    let (public_path, secret_path) = (with_suffix(out, ".pub"), with_suffix(out, ".key"));
    refuse_to_replace(&public_path)?;
    refuse_to_replace(&secret_path)?;
    let now = dates::now();
    let expires = dates::parse_expiry(&expiry.expires, now)?;
    if !Card::is_allowed_name(name) {
        return Err(
            "the name must be under 256 bytes, with no control characters, \
                    invisible characters or text-direction marks"
                .into(),
        );
    }

    let key = SecretKey::generate()?;
    let card = Card::new(&key, name, now, expires)?;
    let secret = protect(&key, lock, passphrases)?;
    save(&secret_path, |output| Ok(output.write_all(&secret)?))?;
    save(&public_path, |output| {
        Ok(output.write_all(&card.to_bytes())?)
    })?;

    println!("Share this:        {}", public_path.display());
    println!("Keep this private: {}", secret_path.display());
    println!("Name:              {name}");
    println!(
        "Expires:           {}",
        expires.map_or("never".into(), dates::show)
    );
    println!("Fingerprint:       {}", key.public_key().fingerprint());
    Ok(key)
}

/// Encode a private key with the protection asked for.
fn protect(key: &SecretKey, lock: &Lock, passphrases: &Passphrases) -> Result<Zeroizing<Vec<u8>>> {
    if lock.no_passphrase {
        return Ok(key.to_bytes()?);
    }
    if let Some(spec) = &lock.lock_with {
        let (name, argument) = spec.split_once(':').unwrap_or((spec, ""));
        let bytes = key.to_plugin_bytes(name, argument, |unlock| {
            plugin::run(name, "wrap", argument, unlock).map(|wrapped| wrapped.to_vec())
        });
        return match bytes {
            Ok(bytes) => Ok(Zeroizing::new(bytes)),
            Err(e) if e.downcast_ref() == Some(&ropework_core::Error::InvalidKey) => Err(format!(
                "--lock-with {spec}: plugin names use only a-z, 0-9 and -, and the \
                 argument can't contain control characters"
            )
            .into()),
            Err(e) => Err(e),
        };
    }
    Ok(Zeroizing::new(
        key.to_protected_bytes(&passphrases.for_new_key()?)?,
    ))
}

/// Where passphrases come from: `--passphrase-file`, then the `ROPEWORK_PASSPHRASE`
/// environment variable, then the keyboard, where they are never shown.
///
/// Other programs run by the same user can often read environment variables, so the
/// variable is meant for tests. A file readable only by its owner is safer for scripts.
struct Passphrases<'a>(Option<&'a Path>);

impl Passphrases<'_> {
    fn given(&self) -> Result<Option<Zeroizing<String>>> {
        if let Some(path) = self.0 {
            let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| describe(path, e))?);
            let line = text.lines().next().unwrap_or_default();
            return Ok(Some(Zeroizing::new(line.to_string())));
        }
        Ok(std::env::var("ROPEWORK_PASSPHRASE")
            .ok()
            .map(Zeroizing::new))
    }

    fn for_new_key(&self) -> Result<Zeroizing<String>> {
        let passphrase = match self.given()? {
            Some(passphrase) => passphrase,
            None => {
                let first = Zeroizing::new(rpassword::prompt_password("New passphrase: ")?);
                let second = Zeroizing::new(rpassword::prompt_password("Type it again: ")?);
                if first != second {
                    return Err("the passphrases don't match".into());
                }
                first
            }
        };
        if passphrase.is_empty() {
            return Err("the passphrase is empty. To save without one, use --no-passphrase".into());
        }
        Ok(passphrase)
    }

    fn for_existing_key(&self) -> Result<Zeroizing<String>> {
        match self.given()? {
            Some(passphrase) => Ok(passphrase),
            None => Ok(Zeroizing::new(rpassword::prompt_password("Passphrase: ")?)),
        }
    }
}

fn read_card(path: &Path) -> Result<Card> {
    let bytes = fs::read(path).map_err(|e| describe(path, e))?;
    if is_revocation(&bytes) {
        return Err(describe(
            path,
            "this is a revocation on its own, not a key card",
        ));
    }
    Card::from_bytes(&bytes).map_err(|e| describe(path, e))
}

fn read_secret_key(path: &Path, passphrases: &Passphrases) -> Result<SecretKey> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| describe(path, e))?);
    if SecretKey::is_plugin_locked(&bytes) {
        return SecretKey::from_plugin_bytes(&bytes, |lock: &PluginLock| {
            plugin::run(&lock.plugin, "unwrap", &lock.argument, &lock.wrapped)
        })
        .map_err(|e| match e.downcast_ref() {
            Some(ropework_core::Error::WrongPassphrase) => describe(
                path,
                "the plugin gave back the wrong key, or the private key file is damaged",
            ),
            _ => describe(path, e),
        });
    }
    if !SecretKey::is_protected(&bytes) {
        return SecretKey::from_bytes(&bytes).map_err(|e| describe(path, e));
    }
    Ok(SecretKey::from_protected_bytes(
        &bytes,
        &passphrases.for_existing_key()?,
    )?)
}

fn open(path: &Path) -> Result<Box<dyn Read>> {
    if is_std(path) {
        return Ok(Box::new(std::io::stdin().lock()));
    }
    let file = File::open(path).map_err(|e| describe(path, e))?;
    if file.metadata()?.is_dir() {
        return Err(describe(path, "this is a folder, not a file"));
    }
    Ok(Box::new(BufReader::new(file)))
}

/// Write to a temporary file, and give it its real name only if everything worked.
/// This keeps a damaged or cut-off file from ever appearing as a finished result.
///
/// Standard output can't be taken back, so it gets data as soon as it is checked; if
/// anything fails later, the person is told to throw away what they received.
fn save<T>(path: &Path, write: impl FnOnce(&mut dyn Write) -> Result<T>) -> Result<T> {
    if is_std(path) {
        let stdout = std::io::stdout();
        if stdout.is_terminal() {
            return Err("won't write encrypted or binary data to the terminal; use --out".into());
        }
        let mut output = BufWriter::new(stdout.lock());
        let result = write(&mut output).map_err(|error| {
            format!("{error}. Throw away anything already written to standard output")
        })?;
        output.flush()?;
        return Ok(result);
    }
    refuse_to_replace(path)?;
    let folder = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // On Unix, only the current user can read the temporary file or the finished one.
    let mut file = NamedTempFile::new_in(folder).map_err(|e| describe(folder, e))?;
    let mut output = BufWriter::new(&mut file);
    let result = write(&mut output)?;
    output.flush()?;
    drop(output);
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .map_err(|e| describe(path, e.error))?;
    Ok(result)
}

fn refuse_to_replace(path: &Path) -> Result<()> {
    if is_std(path) {
        return Ok(());
    }
    match path.try_exists()? {
        true => Err(describe(path, "already exists, and won't be replaced")),
        false => Ok(()),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}

fn describe(path: &Path, problem: impl std::fmt::Display) -> Box<dyn Error> {
    format!("{}: {problem}", path.display()).into()
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    /// clap checks the command's definition (unique names, valid groups and so on) only in
    /// debug builds, so CI runs this test without --release as well.
    #[test]
    fn the_command_definition_is_valid() {
        super::Cli::command().debug_assert();
    }
}
