//! Key cards, revocations, plugin-locked keys and file headers, from any bytes: each must
//! be refused cleanly or read back exactly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ropework_core::{Card, PluginLock, SecretKey, inspect, is_revocation};
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    if let Ok(card) = Card::from_bytes(data) {
        assert_eq!(card.to_bytes(), data);
        assert_eq!(Card::from_bytes(&card.to_bytes()).unwrap(), card);
        let _ = card.status(0);
        let _ = card.status(u64::MAX);
    }
    let _ = is_revocation(data);
    if let Ok(lock) = PluginLock::from_bytes(data) {
        assert!(!lock.plugin.is_empty() && !lock.wrapped.is_empty());
    }
    // Whatever the plugin answers, a damaged file must be refused without a crash.
    let answer = data.get(..32).unwrap_or(data).to_vec();
    let _ = SecretKey::from_plugin_bytes(data, |_| {
        Ok::<_, ropework_core::Error>(Zeroizing::new(answer.clone()))
    });
    let _ = inspect(data);
});
