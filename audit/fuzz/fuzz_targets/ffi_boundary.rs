//! The C interface with arbitrary bytes (valid pointers, any contents). No function may
//! report a panic (RW_ERR_PANIC), and a returned buffer must have the stated length.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ropework_core::{Card, SecretKey};
use ropework_ffi::*;

static SECRET: LazyLock<Vec<u8>> =
    LazyLock::new(|| SecretKey::generate().unwrap().to_bytes().unwrap().to_vec());
static CARD: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let key = SecretKey::from_bytes(&SECRET).unwrap();
    Card::new(&key, "fuzz", 1, None).unwrap().to_bytes()
});

fn empty() -> RwBytes {
    RwBytes { data: std::ptr::null_mut(), len: 0 }
}

fuzz_target!(|data: &[u8]| {
    unsafe {
        let mut out = empty();
        let mut signed = 0;
        let code = rw_decrypt(SECRET.as_ptr(), SECRET.len(), CARD.as_ptr(), CARD.len(),
                              data.as_ptr(), data.len(), &mut out, &mut signed);
        assert_ne!(code, RW_ERR_PANIC);
        rw_bytes_free(out);

        // Arbitrary bytes as the private key and as the sender card.
        let mut out = empty();
        let code = rw_decrypt(data.as_ptr(), data.len(), data.as_ptr(), data.len(),
                              data.as_ptr(), data.len(), &mut out, std::ptr::null_mut());
        assert_ne!(code, RW_ERR_PANIC);
        rw_bytes_free(out);

        let mut out = empty();
        let code = rw_open_secret(data.as_ptr(), data.len(), std::ptr::null(), &mut out);
        assert_ne!(code, RW_ERR_PANIC);
        if code == RW_OK {
            assert!(!out.data.is_null() && out.len > 0);
        }
        rw_bytes_free(out);

        let (mut s, mut r) = (0, 0);
        assert_ne!(rw_card_status(data.as_ptr(), data.len(), 0, &mut s, &mut r), RW_ERR_PANIC);
        let mut fp = [0 as std::ffi::c_char; 80];
        assert_ne!(rw_fingerprint(data.as_ptr(), data.len(), fp.as_mut_ptr()), RW_ERR_PANIC);

        // Encrypt to arbitrary "cards", up to three of them.
        let parts: Vec<&[u8]> = data.chunks(data.len().max(1).div_ceil(3)).collect();
        let ptrs: Vec<*const u8> = parts.iter().map(|p| p.as_ptr()).collect();
        let lens: Vec<usize> = parts.iter().map(|p| p.len()).collect();
        let mut out = empty();
        let code = rw_encrypt(ptrs.as_ptr(), lens.as_ptr(), parts.len(), std::ptr::null(), 0,
                              data.as_ptr(), data.len(), 0, &mut out);
        assert_ne!(code, RW_ERR_PANIC);
        rw_bytes_free(out);
    }
});
