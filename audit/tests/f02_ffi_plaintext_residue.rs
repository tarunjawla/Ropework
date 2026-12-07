//! RW-AUDIT-02: `rw_decrypt` leaves an unwiped copy of the plaintext in freed heap memory.
//!
//! `rw_decrypt` collects the plaintext in a `Vec` with capacity `file.len()`, which is
//! always larger than the plaintext (header and seals). `RwBytes::from_vec` then calls
//! `into_boxed_slice`, which shrinks the allocation. When the allocator moves the block to
//! shrink it, the old block, holding the whole plaintext, is freed without being wiped.
//! SECURITY.md says the C library "wipes the buffers it returns when they are freed"; the
//! returned buffer is wiped, but this earlier copy is not.
//!
//! The test wraps the system allocator. Whenever a block is freed (or moved away from by
//! `realloc`) while still containing a marker from the plaintext, it records it. Whether
//! the freed bytes can later be read depends on the platform allocator (macOS zeroes some
//! freed blocks; glibc and Windows generally do not), so this shows what Ropework does,
//! not what every allocator does afterwards.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ropework_core::{Card, SecretKey, decrypt, encrypt};
use ropework_ffi::{RwBytes, rw_bytes_free, rw_decrypt};

const MARKER: &[u8; 16] = b"PLAINTEXT-MARKER";

struct Watch;
static ON: AtomicBool = AtomicBool::new(false);
static FREED_WITH_MARKER: AtomicUsize = AtomicUsize::new(0);

unsafe fn has_marker(ptr: *const u8, len: usize) -> bool {
    if len < MARKER.len() {
        return false;
    }
    // SAFETY: the allocator owns `len` initialised-or-not bytes at `ptr`; reading them as
    // bytes is what a heap scanner would do.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    bytes.windows(MARKER.len()).any(|w| w == MARKER)
}

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ON.load(Ordering::SeqCst) && unsafe { has_marker(ptr, layout.size()) } {
            FREED_WITH_MARKER.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let had = ON.load(Ordering::SeqCst) && unsafe { has_marker(ptr, layout.size()) };
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if had && new != ptr {
            FREED_WITH_MARKER.fetch_add(1, Ordering::SeqCst);
        }
        new
    }
}

#[global_allocator]
static GLOBAL: Watch = Watch;

fn plaintext() -> Vec<u8> {
    MARKER.repeat(4096 / MARKER.len())
}

/// Runs `body` with the watch on and returns how many marked blocks were freed unwiped.
fn watch(body: impl FnOnce()) -> usize {
    FREED_WITH_MARKER.store(0, Ordering::SeqCst);
    ON.store(true, Ordering::SeqCst);
    body();
    ON.store(false, Ordering::SeqCst);
    FREED_WITH_MARKER.load(Ordering::SeqCst)
}

fn ffi_open(secret: &[u8], file: &[u8]) -> RwBytes {
    let mut out = RwBytes {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let code = unsafe {
        rw_decrypt(
            secret.as_ptr(),
            secret.len(),
            std::ptr::null(),
            0,
            file.as_ptr(),
            file.len(),
            &mut out,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(code, 0);
    out
}

// One test function, so the global watch flag is never shared between threads.
#[test]
fn poc_rw_decrypt_frees_an_unwiped_plaintext_copy() {
    let key = SecretKey::generate().unwrap();
    let _card = Card::new(&key, "test", 1, None).unwrap();
    let secret = key.to_bytes().unwrap().to_vec();
    let data = plaintext();
    let file = encrypt(&key.public_key(), &data).unwrap();

    // The Rust API: decrypt() reserves exactly enough and returns a Zeroizing buffer.
    let rust_api = watch(|| {
        let opened = decrypt(&key, &file).unwrap();
        assert_eq!(opened.as_slice(), data.as_slice());
        drop(opened);
    });

    // The C API, used as documented: open, copy out, free with rw_bytes_free.
    let c_api = watch(|| {
        let out = ffi_open(&secret, &file);
        assert_eq!(out.len, data.len());
        unsafe { rw_bytes_free(out) };
    });

    println!("unwiped plaintext blocks freed: Rust API {rust_api}, C API {c_api}");
    assert_eq!(rust_api, 0, "the Rust API should leave nothing behind");
    assert!(c_api >= 1, "expected rw_decrypt to free an unwiped plaintext copy");
}
