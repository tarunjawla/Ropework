//! Key cards: a public key with its owner's name and expiry date, signed by that key, and
//! any revocations its owner has added (SPEC section 4.2).

use crate::keys::{BARE_PREFIX, CARD_PREFIX, PUBLIC_LEN};
use crate::sign::{SIGNATURE, Summary, verify};
use crate::{Error, PublicKey, SecretKey};

const REVOCATION_PREFIX: &[u8; 10] = b"ROPEWREV\x00\x01";
const CARD_LABEL: &[u8; 32] = b"Ropework key card self-signature";
const REVOCATION_LABEL: &[u8; 32] = b"Ropework key revocation by owner";
/// The longest name, in bytes of UTF-8.
pub const MAX_NAME: usize = 255;
/// The most revocations one card can carry. Each takes a signature check to read.
const MAX_REVOCATIONS: usize = 8;
const REVOCATION_LEN: usize = REVOCATION_PREFIX.len() + 8 + 1 + 32 + SIGNATURE;

/// Why a key was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// Its owner stopped using it.
    Retired = 3,
    /// Its owner made a new key to use instead.
    Replaced = 2,
    /// Someone else may have its private key. Signatures made with it can't be trusted.
    Compromised = 1,
}

impl Reason {
    fn from_byte(byte: u8) -> Result<Self, Error> {
        match byte {
            1 => Ok(Reason::Compromised),
            2 => Ok(Reason::Replaced),
            3 => Ok(Reason::Retired),
            _ => Err(Error::InvalidKey),
        }
    }

    /// How serious it is: compromised is the most serious, retired the least.
    fn severity(self) -> u8 {
        4 - self as u8
    }
}

/// A statement, signed by a key, that the key must no longer be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    /// When it was revoked, in seconds since 1970 (UTC).
    pub time: u64,
    /// Why.
    pub reason: Reason,
    /// For [`Reason::Replaced`]: the fingerprint of the new key, from
    /// [`PublicKey::fingerprint_bytes`].
    pub successor: Option<[u8; 32]>,
}

/// Whether a card can be used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Neither expired nor revoked.
    Valid,
    /// Its expiry date, in seconds since 1970, has passed.
    Expired(u64),
    /// Its owner revoked it. If there are several revocations, this is the most serious.
    Revoked(Revocation),
}

/// A public key with details about it, as saved in a `.pub` file.
///
/// Cards from Ropework 0.4 and earlier are bare keys with no name or dates. They are still
/// read, and can still be revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    key: PublicKey,
    name: Option<String>,
    created: Option<u64>,
    expires: Option<u64>,
    revocations: Vec<Revocation>,
    bytes: Vec<u8>,
}

impl Card {
    /// Whether a card may have this name: at most [`MAX_NAME`] bytes, with no character
    /// that could rewrite, reorder or hide what is shown, such as controls, bidirectional
    /// overrides, invisible characters, and line or paragraph separators.
    #[must_use]
    pub fn is_allowed_name(name: &str) -> bool {
        name.len() <= MAX_NAME && !name.chars().any(hides_or_moves_text)
    }

    /// Make a signed card for `key`. Times are in seconds since 1970 (UTC).
    pub fn new(
        key: &SecretKey,
        name: &str,
        created: u64,
        expires: Option<u64>,
    ) -> Result<Self, Error> {
        check_name(name)?;
        if expires.is_some_and(|expires| expires <= created) {
            return Err(Error::InvalidKey);
        }
        let public = key.public_key();
        let mut bytes = Vec::with_capacity(CARD_PREFIX.len() + 1 + name.len() + 16 + PUBLIC_LEN);
        bytes.extend_from_slice(CARD_PREFIX);
        bytes.push(name.len() as u8);
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(&created.to_be_bytes());
        bytes.extend_from_slice(&expires.unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(&public.0);
        let signature = key.sign.sign(Summary::new(CARD_LABEL, &[&bytes]))?;
        bytes.extend_from_slice(&signature);
        Ok(Self {
            key: public,
            name: Some(name.to_string()),
            created: Some(created),
            expires,
            revocations: Vec::new(),
            bytes,
        })
    }

    /// Read a card written by [`Card::to_bytes`], or a bare public key, followed by any
    /// number of revocations. Every signature is checked.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (mut card, rest) = if let Some(rest) = bytes.strip_prefix(BARE_PREFIX) {
            let (key, rest) = rest.split_at_checked(PUBLIC_LEN).ok_or(Error::InvalidKey)?;
            let card = Self {
                key: PublicKey::check(key)?,
                name: None,
                created: None,
                expires: None,
                revocations: Vec::new(),
                bytes: bytes[..BARE_PREFIX.len() + PUBLIC_LEN].to_vec(),
            };
            (card, rest)
        } else {
            Self::read_signed(bytes)?
        };
        if rest.len() % REVOCATION_LEN != 0 || rest.len() / REVOCATION_LEN > MAX_REVOCATIONS {
            return Err(Error::InvalidKey);
        }
        for statement in rest.chunks(REVOCATION_LEN) {
            card.revocations
                .push(read_revocation(&card.key, statement)?);
        }
        card.bytes.extend_from_slice(rest);
        Ok(card)
    }

    fn read_signed(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let rest = bytes.strip_prefix(CARD_PREFIX).ok_or(Error::InvalidKey)?;
        let (&name_len, rest) = rest.split_first().ok_or(Error::InvalidKey)?;
        let (name, rest) = rest
            .split_at_checked(usize::from(name_len))
            .ok_or(Error::InvalidKey)?;
        let name = std::str::from_utf8(name).map_err(|_| Error::InvalidKey)?;
        check_name(name)?;
        let (created, rest) = read_u64(rest)?;
        let (expires, rest) = read_u64(rest)?;
        let (key, rest) = rest.split_at_checked(PUBLIC_LEN).ok_or(Error::InvalidKey)?;
        let (signature, rest) = rest.split_at_checked(SIGNATURE).ok_or(Error::InvalidKey)?;
        let signed = &bytes[..bytes.len() - rest.len() - SIGNATURE];
        let expires = (expires != 0).then_some(expires);
        if expires.is_some_and(|expires| expires <= created) {
            return Err(Error::InvalidKey);
        }
        let key = PublicKey::check(key)?;
        let [.., sign] = key.parts();
        if !verify(sign, Summary::new(CARD_LABEL, &[signed]), signature) {
            return Err(Error::InvalidKey);
        }
        let card = Self {
            key,
            name: Some(name.to_string()),
            created: Some(created),
            expires,
            revocations: Vec::new(),
            bytes: bytes[..bytes.len() - rest.len()].to_vec(),
        };
        Ok((card, rest))
    }

    /// Encode the card, with its revocations, for saving or sending.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The public key, for [`encrypt_stream`](crate::encrypt_stream). Check
    /// [`Card::status`] first.
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The owner's name, if the card has one.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// When the card was made, in seconds since 1970 (UTC).
    pub fn created(&self) -> Option<u64> {
        self.created
    }

    /// When the key stops being valid for new files, in seconds since 1970 (UTC).
    pub fn expires(&self) -> Option<u64> {
        self.expires
    }

    /// Every revocation on the card.
    pub fn revocations(&self) -> &[Revocation] {
        &self.revocations
    }

    /// Whether the key can be used at `now`, in seconds since 1970 (UTC).
    pub fn status(&self, now: u64) -> Status {
        // The most serious revocation wins, then the earliest.
        let worst = self
            .revocations
            .iter()
            .max_by_key(|r| (r.reason.severity(), u64::MAX - r.time));
        match (worst, self.expires) {
            (Some(revocation), _) => Status::Revoked(*revocation),
            (None, Some(expires)) if now >= expires => Status::Expired(expires),
            _ => Status::Valid,
        }
    }

    /// Add a revocation made with [`revoke`].
    pub fn add_revocation(&mut self, statement: &[u8]) -> Result<(), Error> {
        if self.revocations.len() >= MAX_REVOCATIONS {
            return Err(Error::InvalidKey);
        }
        let revocation = read_revocation(&self.key, statement)?;
        self.revocations.push(revocation);
        self.bytes.extend_from_slice(statement);
        Ok(())
    }
}

/// Make a signed statement that `key` must no longer be used. Add it to the key's card
/// with [`Card::add_revocation`], or append it to a saved card: a card followed by a
/// revocation is a revoked card.
///
/// It can be made in advance and kept somewhere safe, for when the key is lost.
pub fn revoke(
    key: &SecretKey,
    time: u64,
    reason: Reason,
    successor: Option<&PublicKey>,
) -> Result<Vec<u8>, Error> {
    if successor.is_some() != (reason == Reason::Replaced) {
        return Err(Error::InvalidKey);
    }
    let successor = successor.map_or([0; 32], PublicKey::fingerprint_bytes);
    let mut statement = Vec::with_capacity(REVOCATION_LEN);
    statement.extend_from_slice(REVOCATION_PREFIX);
    statement.extend_from_slice(&time.to_be_bytes());
    statement.push(reason as u8);
    statement.extend_from_slice(&successor);
    let summary = Summary::new(REVOCATION_LABEL, &[&key.public_key().0, &statement]);
    statement.extend_from_slice(&key.sign.sign(summary)?);
    Ok(statement)
}

/// Whether these bytes are a revocation on its own, not yet added to a card.
pub fn is_revocation(bytes: &[u8]) -> bool {
    bytes.starts_with(REVOCATION_PREFIX)
}

fn read_revocation(key: &PublicKey, statement: &[u8]) -> Result<Revocation, Error> {
    if statement.len() != REVOCATION_LEN {
        return Err(Error::InvalidKey);
    }
    let rest = statement
        .strip_prefix(REVOCATION_PREFIX)
        .ok_or(Error::InvalidKey)?;
    let (time, rest) = read_u64(rest)?;
    let reason = Reason::from_byte(rest[0])?;
    let (successor, signature) = rest[1..].split_at(32);
    let successor: [u8; 32] = successor.try_into().map_err(|_| Error::InvalidKey)?;
    let has_successor = successor != [0; 32];
    if has_successor != (reason == Reason::Replaced) {
        return Err(Error::InvalidKey);
    }
    let signed = &statement[..statement.len() - SIGNATURE];
    let [.., sign] = key.parts();
    let summary = Summary::new(REVOCATION_LABEL, &[&key.0, signed]);
    if !verify(sign, summary, signature) {
        return Err(Error::InvalidKey);
    }
    Ok(Revocation {
        time,
        reason,
        successor: has_successor.then_some(successor),
    })
}

/// Names are shown in terminals and other programs, so characters that could rewrite,
/// reorder or hide what is on screen are refused. See [`Card::is_allowed_name`].
fn check_name(name: &str) -> Result<(), Error> {
    if !Card::is_allowed_name(name) {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Whether `c` can change how the text around it is shown without being visible itself:
/// controls (Unicode category Cc), line and paragraph separators (Zl, Zp), and format
/// characters (Cf), which include the bidirectional overrides and isolates and invisible
/// characters such as U+200B and U+FEFF. The zero-width non-joiner and joiner (U+200C,
/// U+200D) are allowed: Persian, the Indic scripts and emoji need them to be written
/// correctly, and they can't reorder or break a line.
///
/// The format characters are listed by hand (Unicode 16.0, category Cf), as the standard
/// library has no table of categories.
fn hides_or_moves_text(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}'
                | '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}

fn read_u64(bytes: &[u8]) -> Result<(u64, &[u8]), Error> {
    let (number, rest) = bytes.split_first_chunk::<8>().ok_or(Error::InvalidKey)?;
    Ok((u64::from_be_bytes(*number), rest))
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;
    use crate::file::tests::{hex, vector4};

    static KEY: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
    static CARD: LazyLock<Card> =
        LazyLock::new(|| Card::new(&KEY, "Ana Silva", 1_000, Some(2_000)).unwrap());

    #[test]
    fn a_card_reads_back_with_its_details() {
        let card = Card::from_bytes(&CARD.to_bytes()).unwrap();
        assert_eq!(card, *CARD);
        assert_eq!(card.name(), Some("Ana Silva"));
        assert_eq!((card.created(), card.expires()), (Some(1_000), Some(2_000)));
        assert_eq!(card.key(), &KEY.public_key());
        assert_eq!(card.status(1_999), Status::Valid);
        assert_eq!(card.status(2_000), Status::Expired(2_000));
        // A card is also a public key.
        assert_eq!(
            PublicKey::from_bytes(&card.to_bytes()).unwrap(),
            KEY.public_key()
        );
    }

    #[test]
    fn changing_any_detail_breaks_the_signature() {
        let bytes = CARD.to_bytes();
        // The name, the dates, and the key's first byte.
        for at in [12, 21, 29, 30, 40, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert_eq!(
                Card::from_bytes(&changed),
                Err(Error::InvalidKey),
                "byte {at}"
            );
        }
    }

    #[test]
    fn a_card_signed_by_another_key_is_refused() {
        let other = SecretKey::generate().unwrap();
        let theirs = Card::new(&other, "Ana Silva", 1_000, Some(2_000)).unwrap();
        // Ana's details and key, with a signature from someone else.
        let mut forged = CARD.to_bytes();
        let start = forged.len() - SIGNATURE;
        forged[start..].copy_from_slice(&theirs.to_bytes()[start..]);
        assert_eq!(Card::from_bytes(&forged), Err(Error::InvalidKey));
    }

    #[test]
    fn names_with_control_characters_are_refused() {
        for name in [
            "line\nbreak",
            "\u{1b}[2Jclear",
            "tab\there",
            &"x".repeat(256),
        ] {
            assert_eq!(
                Card::new(&KEY, name, 1, None),
                Err(Error::InvalidKey),
                "{name:?}"
            );
        }
        assert!(Card::new(&KEY, "Zoë Ångström 中文", 1, None).is_ok());
    }

    #[test]
    fn a_revoked_card_says_so() {
        let next = SecretKey::generate().unwrap();
        let statement = revoke(&KEY, 1_500, Reason::Replaced, Some(&next.public_key())).unwrap();
        assert!(is_revocation(&statement));
        let mut card = CARD.clone();
        card.add_revocation(&statement).unwrap();
        let read = Card::from_bytes(&card.to_bytes()).unwrap();
        let expected = Revocation {
            time: 1_500,
            reason: Reason::Replaced,
            successor: Some(next.public_key().fingerprint_bytes()),
        };
        assert_eq!(read.status(1_600), Status::Revoked(expected));
        // Appending the saved statement to the saved card does the same.
        let appended = [CARD.to_bytes(), statement].concat();
        assert_eq!(Card::from_bytes(&appended).unwrap(), read);
    }

    #[test]
    fn the_most_serious_revocation_wins() {
        let mut card = CARD.clone();
        for (time, reason) in [(10, Reason::Retired), (20, Reason::Compromised)] {
            card.add_revocation(&revoke(&KEY, time, reason, None).unwrap())
                .unwrap();
        }
        let Status::Revoked(worst) = card.status(0) else {
            panic!("not revoked")
        };
        assert_eq!((worst.time, worst.reason), (20, Reason::Compromised));
    }

    #[test]
    fn only_the_key_itself_can_revoke_it() {
        let other = SecretKey::generate().unwrap();
        let statement = revoke(&other, 1, Reason::Compromised, None).unwrap();
        let mut card = CARD.clone();
        assert_eq!(card.add_revocation(&statement), Err(Error::InvalidKey));
        let appended = [CARD.to_bytes(), statement].concat();
        assert_eq!(Card::from_bytes(&appended), Err(Error::InvalidKey));
    }

    #[test]
    fn a_successor_goes_with_replaced_and_nothing_else() {
        let next = KEY.public_key();
        assert!(revoke(&KEY, 1, Reason::Replaced, None).is_err());
        assert!(revoke(&KEY, 1, Reason::Compromised, Some(&next)).is_err());
    }

    #[test]
    fn bare_keys_from_older_versions_are_cards_without_details() {
        let bare = KEY.public_key().to_bytes();
        let card = Card::from_bytes(&bare).unwrap();
        assert_eq!(
            (card.name(), card.created(), card.expires()),
            (None, None, None)
        );
        assert_eq!(card.status(u64::MAX), Status::Valid);
        // They can be revoked too.
        let statement = revoke(&KEY, 5, Reason::Retired, None).unwrap();
        let revoked = Card::from_bytes(&[bare, statement].concat()).unwrap();
        assert!(matches!(revoked.status(0), Status::Revoked(_)));
    }

    #[test]
    fn expiry_must_come_after_creation() {
        assert_eq!(Card::new(&KEY, "x", 10, Some(10)), Err(Error::InvalidKey));
    }

    #[test]
    fn what_gets_signed_matches_the_vectors() {
        // A card's signed part, and a revocation's, for a fixed key (see vectors/).
        use crate::file::tests::pattern;
        let key = pattern(PUBLIC_LEN, 1);
        let card = [
            CARD_PREFIX.as_slice(),
            &[3],
            b"Ana",
            &1_000u64.to_be_bytes(),
            &0u64.to_be_bytes(),
            &key,
        ]
        .concat();
        let summary = Summary::new(CARD_LABEL, &[&card]).finish();
        assert_eq!(hex(&summary), vector4("card-summary"));
        let statement = [
            REVOCATION_PREFIX.as_slice(),
            &1_500u64.to_be_bytes(),
            &[2],
            &pattern(32, 3),
        ]
        .concat();
        let summary = Summary::new(REVOCATION_LABEL, &[&key, &statement]).finish();
        assert_eq!(hex(&summary), vector4("revocation-summary"));
    }
}
