//! RW-AUDIT-02 (audit/SECURITY_FINDINGS.md): the C interface must not free a copy of the
//! plaintext without wiping it. SECURITY.md says it "wipes the buffers it returns when
//! they are freed"; this checks that no other copy is left behind either.
//!
//! The test wraps the system allocator and counts blocks that are freed, or moved away from
//! by `realloc`, while they still hold a marker from the plaintext.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ropework_core::{SecretKey, decrypt, encrypt};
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

fn plaintext(len: usize) -> Vec<u8> {
    MARKER.repeat(len / MARKER.len())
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
fn rw_audit_02_rw_decrypt_leaves_no_unwiped_plaintext_behind() {
    let key = SecretKey::generate().unwrap();
    let secret = key.to_bytes().unwrap().to_vec();
    for len in [16, 4096, 100_000, 300_000] {
        let data = plaintext(len);
        let file = encrypt(&key.public_key(), &data).unwrap();
        // The Rust API, for comparison.
        let rust_api = watch(|| drop(decrypt(&key, &file).unwrap()));
        // The C API, used as documented: open, copy out, free with rw_bytes_free.
        let c_api = watch(|| {
            let out = ffi_open(&secret, &file);
            assert_eq!(out.len, data.len());
            // SAFETY: `out` came from rw_decrypt and is freed once.
            assert_eq!(
                unsafe { std::slice::from_raw_parts(out.data, out.len) },
                data.as_slice()
            );
            unsafe { rw_bytes_free(out) };
        });
        assert_eq!(
            rust_api, 0,
            "{len} bytes: the Rust API left plaintext behind"
        );
        assert_eq!(
            c_api, 0,
            "{len} bytes: rw_decrypt freed {c_api} unwiped copies"
        );
    }
}
