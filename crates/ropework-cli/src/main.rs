//! The `ropework` command.
#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, IsTerminal, Read, Write};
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
        /// Save the private key without a passphrase
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Encrypt a file for one or more people
    Encrypt {
        /// The file to encrypt, or - to read from standard input
        file: PathBuf,
        /// A recipient's public key file. Repeat it for more recipients, and include your
        /// own key to be able to open the file yourself
        #[arg(long, value_name = "KEY.pub", required = true)]
        to: Vec<PathBuf>,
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
        /// Your private key file
        #[arg(long, value_name = "KEY.key")]
        key: PathBuf,
        /// The sender's public key file. Opens the file only if they signed it
        #[arg(long, value_name = "KEY.pub")]
        from: Option<PathBuf>,
        /// Where to save the result, or - for standard output [default: FILE without .rope]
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
        Command::Keygen { out, no_passphrase } => keygen(&out, no_passphrase, &passphrases),
        Command::Encrypt {
            file,
            to,
            from,
            out,
        } => {
            let recipients = to
                .iter()
                .map(|path| read_public_key(path))
                .collect::<Result<Vec<_>>>()?;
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
            let recipients: Vec<&PublicKey> = recipients.iter().collect();
            save(&out, |output| {
                Ok(encrypt_stream(&recipients, sender.as_ref(), input, output)?)
            })?;
            say(&out, &format!("Encrypted: {}", shown(&out)));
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
            let sender = from.as_deref().map(read_public_key).transpose()?;
            let key = read_secret_key(&key, &passphrases)?;
            let signed = save(&out, |output| {
                Ok(decrypt_stream(&key, sender.as_ref(), input, output)?)
            })?;
            say(&out, &format!("Decrypted: {}", shown(&out)));
            match from {
                Some(from) => say(&out, &format!("Signed by the owner of {}", from.display())),
                None if signed => say(&out, "Sender not checked. To check, add --from KEY.pub"),
                None => say(&out, "Not signed, so anyone could have sent it"),
            }
            Ok(())
        }
        Command::Fingerprint { key } => {
            println!("{}", read_public_key(&key)?.fingerprint());
            Ok(())
        }
    }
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

fn keygen(name: &Path, no_passphrase: bool, passphrases: &Passphrases) -> Result<()> {
    let (public_path, secret_path) = (with_suffix(name, ".pub"), with_suffix(name, ".key"));
    refuse_to_replace(&public_path)?;
    refuse_to_replace(&secret_path)?;

    let key = SecretKey::generate()?;
    let secret = if no_passphrase {
        key.to_bytes()?
    } else {
        Zeroizing::new(key.to_protected_bytes(&passphrases.for_new_key()?)?)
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

fn read_public_key(path: &Path) -> Result<PublicKey> {
    let bytes = fs::read(path).map_err(|e| describe(path, e))?;
    PublicKey::from_bytes(&bytes).map_err(|e| describe(path, e))
}

fn read_secret_key(path: &Path, passphrases: &Passphrases) -> Result<SecretKey> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| describe(path, e))?);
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
            format!("{error}. Throw away what was written to standard output: it is incomplete")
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
