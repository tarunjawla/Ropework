/*
 * ropework.h: C interface to Ropework, experimental file encryption designed to survive
 * any one of its algorithms breaking. Link with the ropework_ffi library, built by
 *
 *     cargo build --release -p ropework-ffi
 *
 * as target/release/libropework_ffi.{a,so,dylib} or ropework_ffi.{lib,dll}.
 *
 * NOT PROVEN AND NOT AUDITED. Do not protect real sensitive data with it.
 *
 * Every function returns RW_OK (0) or an error code; rw_error_message describes it.
 * Results come back in rw_bytes, which must be given to rw_bytes_free (it wipes them
 * first). Times are seconds since 1970, UTC. The functions are safe to call from several
 * threads at once.
 */
#ifndef ROPEWORK_H
#define ROPEWORK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *data;
    size_t len;
} rw_bytes;

enum {
    RW_OK = 0,
    RW_ERR_RANDOM = 1,
    RW_ERR_INVALID_KEY = 2,
    RW_ERR_DECRYPTION_FAILED = 3,
    RW_ERR_WRONG_SENDER = 4,
    RW_ERR_WRONG_PASSPHRASE = 5,
    RW_ERR_RECIPIENTS = 6,
    RW_ERR_IO = 7,
    RW_ERR_EXPIRED = 8,
    RW_ERR_REVOKED = 9,
    RW_ERR_ARGUMENT = 20, /* a required pointer was null, or text wasn't UTF-8 */
    RW_ERR_PANIC = 21     /* a bug in Ropework; please report it */
};

/* Wipe and free bytes returned by Ropework. Does nothing if data is NULL. */
void rw_bytes_free(rw_bytes bytes);

/* The library version, such as "0.5.0". Static; don't free. */
const char *rw_version(void);

/* A description of an error code. Static; don't free. */
const char *rw_error_message(int code);

/* Create a key pair. secret_out gets the private key, NOT PROTECTED: lock it with
 * rw_lock_secret before saving it. card_out gets the public key card to share.
 * expires = 0 means never. */
int rw_generate(const char *name, uint64_t now, uint64_t expires,
                rw_bytes *secret_out, rw_bytes *card_out);

/* Lock a private key with a passphrase, for saving. */
int rw_lock_secret(const uint8_t *secret, size_t secret_len, const char *passphrase,
                   rw_bytes *out);

/* Read a private key file, unlocking it with passphrase if it has one (NULL if not).
 * out gets the key unprotected, for the other functions. */
int rw_open_secret(const uint8_t *file, size_t file_len, const char *passphrase,
                   rw_bytes *out);

/* Encrypt data for count recipients, each a key card or bare public key. Cards that have
 * expired or been revoked at `now` are refused. sender is a private key to sign with, or
 * NULL. */
int rw_encrypt(const uint8_t *const *cards, const size_t *card_lens, size_t count,
               const uint8_t *sender, size_t sender_len,
               const uint8_t *data, size_t data_len, uint64_t now, rw_bytes *out);

/* Open a file. sender_card, if not NULL, must have signed it. *is_signed (if not NULL) is
 * set to 1 if the file is signed, which proves nothing unless a sender was given. Doesn't
 * check whether the sender's card is revoked: see rw_card_status. */
int rw_decrypt(const uint8_t *secret, size_t secret_len,
               const uint8_t *sender_card, size_t sender_len,
               const uint8_t *file, size_t file_len, rw_bytes *out, int *is_signed);

/* The fingerprint: 16 groups of 4 hex digits separated by spaces. out needs 80 bytes. */
int rw_fingerprint(const uint8_t *card, size_t card_len, char out[80]);

/* *status: 0 valid, 1 expired, 2 revoked. *reason, if revoked: 1 compromised,
 * 2 replaced, 3 retired; otherwise 0. */
int rw_card_status(const uint8_t *card, size_t card_len, uint64_t now,
                   int *status, int *reason);

#ifdef __cplusplus
}
#endif

#endif /* ROPEWORK_H */
