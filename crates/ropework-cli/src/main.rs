//! The `ropework` command.
#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ropework_core::{PublicKey, SecretKey, decrypt_stream, encrypt_stream};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Experimental file encryption designed to survive any one of its algorithms breaking.
///
/// Not proven and not audited. Don't protect real sensitive files with it.
#[derive(Parser)]
#[command(name = "ropework", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a key pair: NAME.pub to share, and NAME.key to keep private
    Keygen {
        /// Name for the two key files
        #[arg(long, value_name = "NAME")]
        out: PathBuf,
        /// Save the private key without a passphrase
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Encrypt a file for someone
    Encrypt {
        file: PathBuf,
        /// The recipient's public key file
        #[arg(long, value_name = "KEY.pub")]
        to: PathBuf,
        /// Your private key file, to sign the file so the recipient can check it's from you
        #[arg(long, value_name = "KEY.key")]
        from: Option<PathBuf>,
        /// Where to save the result [default: FILE.rope]
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Open a file that was encrypted for you
    Decrypt {
        file: PathBuf,
        /// Your private key file
        #[arg(long, value_name = "KEY.key")]
        key: PathBuf,
        /// The sender's public key file. Opens the file only if they signed it
        #[arg(long, value_name = "KEY.pub")]
        from: Option<PathBuf>,
        /// Where to save the result [default: FILE without .rope]
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show a public key's fingerprint, to check that it's really someone's
    Fingerprint {
        #[arg(value_name = "KEY.pub")]
        key: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Keygen { out, no_passphrase } => keygen(&out, no_passphrase),
        Command::Encrypt {
            file,
            to,
            from,
            out,
        } => {
            let recipient = read_public_key(&to)?;
            let out = out.unwrap_or_else(|| with_suffix(&file, ".rope"));
            let input = open(&file)?;
            // Checked early, so nobody types a passphrase for nothing.
            refuse_to_replace(&out)?;
            let sender = from.as_deref().map(read_secret_key).transpose()?;
            save(&out, |output| {
                Ok(encrypt_stream(&recipient, sender.as_ref(), input, output)?)
            })?;
            println!("Encrypted: {}", out.display());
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
                None if file.extension().is_some_and(|e| e == "rope") => file.with_extension(""),
                None => return Err("choose where to save the result with --out".into()),
            };
            let input = open(&file)?;
            refuse_to_replace(&out)?;
            let sender = from.as_deref().map(read_public_key).transpose()?;
            let key = read_secret_key(&key)?;
            let signed = save(&out, |output| {
                Ok(decrypt_stream(&key, sender.as_ref(), input, output)?)
            })?;
            println!("Decrypted: {}", out.display());
            match from {
                Some(from) => println!("Signed by the owner of {}", from.display()),
                None if signed => println!("Sender not checked. To check, add --from KEY.pub"),
                None => println!("Not signed, so anyone could have sent it"),
            }
            Ok(())
        }
        Command::Fingerprint { key } => {
            println!("{}", read_public_key(&key)?.fingerprint());
            Ok(())
        }
    }
}

fn keygen(name: &Path, no_passphrase: bool) -> Result<()> {
    let (public_path, secret_path) = (with_suffix(name, ".pub"), with_suffix(name, ".key"));
    refuse_to_replace(&public_path)?;
    refuse_to_replace(&secret_path)?;

    let key = SecretKey::generate()?;
    let secret = if no_passphrase {
        key.to_bytes()?
    } else {
        Zeroizing::new(key.to_protected_bytes(&new_passphrase()?)?)
    };
    save(&secret_path, |output| Ok(output.write_all(&secret)?))?;
    save(&public_path, |output| {
        Ok(output.write_all(&key.public_key().to_bytes())?)
    })?;

    println!("Share this:        {}", public_path.display());
    println!("Keep this private: {}", secret_path.display());
    println!("Fingerprint:       {}", key.public_key().fingerprint());
    Ok(())
}

/// For scripts. Otherwise the passphrase is typed in, and never shown.
fn passphrase_from_environment() -> Option<Zeroizing<String>> {
    std::env::var("ROPEWORK_PASSPHRASE")
        .ok()
        .map(Zeroizing::new)
}

fn new_passphrase() -> Result<Zeroizing<String>> {
    let passphrase = match passphrase_from_environment() {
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

fn read_public_key(path: &Path) -> Result<PublicKey> {
    let bytes = fs::read(path).map_err(|e| describe(path, e))?;
    PublicKey::from_bytes(&bytes).map_err(|e| describe(path, e))
}

fn read_secret_key(path: &Path) -> Result<SecretKey> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| describe(path, e))?);
    if !SecretKey::is_protected(&bytes) {
        return SecretKey::from_bytes(&bytes).map_err(|e| describe(path, e));
    }
    let passphrase = match passphrase_from_environment() {
        Some(passphrase) => passphrase,
        None => Zeroizing::new(rpassword::prompt_password("Passphrase: ")?),
    };
    Ok(SecretKey::from_protected_bytes(&bytes, &passphrase)?)
}

fn open(path: &Path) -> Result<BufReader<File>> {
    let file = File::open(path).map_err(|e| describe(path, e))?;
    if file.metadata()?.is_dir() {
        return Err(describe(path, "this is a folder, not a file"));
    }
    Ok(BufReader::new(file))
}

/// Write to a temporary file, and give it its real name only if everything worked.
/// This keeps a damaged or cut-off file from ever appearing as a finished result.
fn save<T>(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<&mut NamedTempFile>) -> Result<T>,
) -> Result<T> {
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
