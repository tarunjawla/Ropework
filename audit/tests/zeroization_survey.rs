//! Survey of secret lifetimes: which operations free heap blocks that still hold private
//! key material or plaintext. Wraps the system allocator and checks every freed (or
//! moved-by-realloc) block for 16-byte needles taken from the secret.
//!
//! Heap only: stack copies and registers are not seen. A freed block is not necessarily
//! readable later (the platform allocator may reuse or zero it). The numbers are evidence
//! of what the code does, not of an exploitable leak. Run with --nocapture to see them.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ropework_core::{SecretKey, decrypt, decrypt_stream, encrypt, encrypt_stream};
use ropework_ffi::{RwBytes, rw_bytes_free, rw_decrypt, rw_open_secret};

const N: usize = 6;
static mut NEEDLES: [[u8; 16]; N] = [[0; 16]; N];
static ON: AtomicBool = AtomicBool::new(false);
static HITS: [AtomicUsize; N] = [const { AtomicUsize::new(0) }; N];

unsafe fn scan(ptr: *const u8, len: usize) -> [bool; N] {
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let needles = unsafe { &*std::ptr::addr_of!(NEEDLES) };
    std::array::from_fn(|i| len >= 16 && bytes.windows(16).any(|w| w == needles[i]))
}

struct Watch;
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ON.load(Ordering::SeqCst) {
            for (i, hit) in unsafe { scan(ptr, layout.size()) }.iter().enumerate() {
                if *hit {
                    HITS[i].fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let found = if ON.load(Ordering::SeqCst) {
            unsafe { scan(ptr, layout.size()) }
        } else {
            [false; N]
        };
        let new = unsafe { System.realloc(ptr, layout, size) };
        if new != ptr {
            for (i, hit) in found.iter().enumerate() {
                if *hit {
                    HITS[i].fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        new
    }
}

#[global_allocator]
static GLOBAL: Watch = Watch;

fn measure(needles: [[u8; 16]; N], body: impl FnOnce()) -> [usize; N] {
    unsafe { *std::ptr::addr_of_mut!(NEEDLES) = needles };
    HITS.iter().for_each(|h| h.store(0, Ordering::SeqCst));
    ON.store(true, Ordering::SeqCst);
    body();
    ON.store(false, Ordering::SeqCst);
    std::array::from_fn(|i| HITS[i].load(Ordering::SeqCst))
}

fn chunk(bytes: &[u8], at: usize) -> [u8; 16] {
    bytes[at..at + 16].try_into().unwrap()
}

#[test]
fn survey() {
    let key = SecretKey::generate().unwrap();
    let file_bytes = key.to_bytes().unwrap().to_vec();
    let len = file_bytes.len();
    // ML-KEM seed, HQC seed, NTRU Prime f and 1/g, ML-DSA seed, RSA key end.
    let names = ["ML-KEM seed", "HQC seed", "NTRU f", "NTRU 1/g", "ML-DSA seed", "RSA key"];
    let key_needles = [
        chunk(&file_bytes, 10),
        chunk(&file_bytes, 74),
        // sntrup1277 secret key: small-encoded f (320 bytes), then 1/g (320), then the
        // public key (public, so not used as a needle), then rho.
        chunk(&file_bytes, 106 + 8),
        chunk(&file_bytes, 106 + 330),
        chunk(&file_bytes, 106 + 3059),
        chunk(&file_bytes, len - 40),
    ];
    let public = key.public_key();
    let small = encrypt(&public, b"x").unwrap();

    let report = |what: &str, hits: [usize; N]| {
        let parts: Vec<String> = names
            .iter()
            .zip(hits)
            .filter(|(_, h)| *h > 0)
            .map(|(n, h)| format!("{n} x{h}"))
            .collect();
        let shown = if parts.is_empty() { "none".to_string() } else { parts.join(", ") };
        println!("{what:<44} unwiped secret blocks freed: {shown}");
        hits
    };

    let load = report(
        "SecretKey::from_bytes then drop",
        measure(key_needles, || drop(SecretKey::from_bytes(&file_bytes).unwrap())),
    );
    let generate_drop = report(
        "SecretKey::generate().to_bytes() then drop",
        // Different key, so needles can't match; included to time the path only.
        measure(key_needles, || drop(key.to_bytes().unwrap())),
    );
    let open = report(
        "decrypt() with a loaded key",
        measure(key_needles, || {
            let k = SecretKey::from_bytes(&file_bytes).unwrap();
            drop(decrypt(&k, &small).unwrap());
            drop(k);
        }),
    );
    let ffi = report(
        "rw_open_secret then rw_bytes_free",
        measure(key_needles, || {
            let mut out = RwBytes { data: std::ptr::null_mut(), len: 0 };
            let code = unsafe {
                rw_open_secret(file_bytes.as_ptr(), file_bytes.len(), std::ptr::null(), &mut out)
            };
            assert_eq!(code, 0);
            unsafe { rw_bytes_free(out) };
        }),
    );

    // Plaintext through the streaming APIs.
    let data = b"SURVEY-PLAINTEXT".repeat(8192); // 128 KiB, three blocks
    let p = [chunk(&data, 0); N];
    let mut f = Vec::new();
    encrypt_stream(&[&public], Some(&key), data.as_slice(), &mut f).unwrap();
    let stream = report(
        "decrypt_stream (signed, 128 KiB) to a Vec",
        measure(p, || {
            let mut out = Vec::with_capacity(data.len());
            decrypt_stream(&key, Some(&public), f.as_slice(), &mut out).unwrap();
            // The caller's own buffer is the caller's business; wipe it so it isn't counted.
            out.iter_mut().for_each(|b| *b = 0);
        }),
    );
    let ffi_plain = report(
        "rw_decrypt (128 KiB) then rw_bytes_free",
        measure(p, || {
            let mut out = RwBytes { data: std::ptr::null_mut(), len: 0 };
            let code = unsafe {
                rw_decrypt(file_bytes.as_ptr(), file_bytes.len(), std::ptr::null(), 0,
                           f.as_ptr(), f.len(), &mut out, std::ptr::null_mut())
            };
            assert_eq!(code, 0);
            unsafe { rw_bytes_free(out) };
        }),
    );
    let _ = (load, generate_drop, open, ffi, stream, ffi_plain);
}
