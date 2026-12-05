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
