//! Runs the "break it" lab in a browser. See `web/`.

use ropework_core::SecretKey;
use ropework_lab::{Algorithm, Referee};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct Lab {
    key: Vec<u8>,
    referee: Referee,
}

#[wasm_bindgen]
impl Lab {
    /// Create new keys and encrypt a message of at least 16 bytes.
    #[wasm_bindgen(constructor)]
    pub fn new(message: &str) -> Result<Lab, JsError> {
        let key = SecretKey::generate()?;
        Ok(Lab {
            key: key.to_bytes()?.to_vec(),
            referee: Referee::new(key, message.as_bytes())?,
        })
    }

    /// Encrypt another message with the same keys.
    pub fn encrypt(&mut self, message: &str) -> Result<(), JsError> {
        self.referee = Referee::new(SecretKey::from_bytes(&self.key)?, message.as_bytes())?;
        Ok(())
    }

    /// Break the named algorithms, and return what the attacker achieved.
    pub fn attack(&self, broken: Vec<String>) -> Attack {
        let broken: Vec<_> = Algorithm::ALL
            .into_iter()
            .filter(|a| broken.iter().any(|b| b == a.name()))
            .collect();
        let outcome = self.referee.judge(&broken);
        Attack {
            read: outcome.read,
            changed: outcome.changed,
            faked: outcome.faked,
            guess: outcome.guess,
        }
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct Attack {
    pub read: bool,
    pub changed: bool,
    pub faked: bool,
    pub guess: Vec<u8>,
}

// These run natively with `cargo test`. Error paths are left out: building a `JsError`
// needs a JavaScript engine.
#[cfg(test)]
mod tests {
    use super::*;
    use ropework_lab::groups;

    const MESSAGE: &str = "Pay Ana 100 euros on Friday.";

    fn names(group: &[Algorithm]) -> Vec<String> {
        group.iter().map(|a| a.name().to_string()).collect()
    }

    fn safe(attack: &Attack) -> bool {
        !attack.read && !attack.changed && !attack.faked
    }

    #[test]
    fn nothing_broken_means_nothing_won() {
        let lab = Lab::new(MESSAGE).unwrap();
        let attack = lab.attack(Vec::new());
        assert!(safe(&attack));
        assert_ne!(attack.guess, MESSAGE.as_bytes());
    }

    #[test]
    fn gives_the_same_answers_as_the_lab() {
        let lab = Lab::new(MESSAGE).unwrap();
        for group in groups(1) {
            assert!(safe(&lab.attack(names(&group))), "{:?}", names(&group));
        }
        let survived = groups(2)
            .iter()
            .filter(|group| safe(&lab.attack(names(group))))
            .count();
        assert_eq!(survived, 40);
    }

    #[test]
    fn breaking_both_ciphers_reveals_the_new_message() {
        let mut lab = Lab::new(MESSAGE).unwrap();
        lab.encrypt("Meeting moved to Thursday.").unwrap();
        let attack = lab.attack(vec!["AES-256".into(), "ChaCha20".into()]);
        assert!(attack.read);
        assert_eq!(attack.guess, b"Meeting moved to Thursday.");
    }

    #[test]
    fn unknown_names_are_ignored() {
        let lab = Lab::new(MESSAGE).unwrap();
        assert!(safe(&lab.attack(vec!["md5".into(), "".into()])));
    }
}
