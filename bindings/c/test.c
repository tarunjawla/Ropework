/* Uses the C interface the way a C program would. Built and run by CI:
 *   cc bindings/c/test.c -I bindings/c -L target/release -lropework_ffi -o rw_test && ./rw_test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ropework.h"

#define CHECK(call)                                                              \
    do {                                                                         \
        int code_ = (call);                                                      \
        if (code_ != RW_OK) {                                                    \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #call,        \
                    rw_error_message(code_));                                    \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define EXPECT(cond)                                                             \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "%s:%d: expected %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

int main(void) {
    uint64_t now = (uint64_t)time(NULL);
    rw_bytes ana_secret, ana_card, ben_secret, ben_card;
    CHECK(rw_generate("Ana", now, 0, &ana_secret, &ana_card));
    CHECK(rw_generate("Ben", now, now + 86400, &ben_secret, &ben_card));

    /* Save Ben's key with a passphrase, and read it back. */
    rw_bytes locked, opened_secret;
    CHECK(rw_lock_secret(ben_secret.data, ben_secret.len, "pass", &locked));
    EXPECT(rw_open_secret(locked.data, locked.len, "wrong", &opened_secret) ==
           RW_ERR_WRONG_PASSPHRASE);
    CHECK(rw_open_secret(locked.data, locked.len, "pass", &opened_secret));

    /* Ana sends Ben a signed file. */
    const char *message = "hello from C";
    const uint8_t *cards[] = {ben_card.data};
    size_t lens[] = {ben_card.len};
    rw_bytes file, plain;
    int is_signed = 0;
    CHECK(rw_encrypt(cards, lens, 1, ana_secret.data, ana_secret.len,
                     (const uint8_t *)message, strlen(message), now, &file));
    CHECK(rw_decrypt(opened_secret.data, opened_secret.len, ana_card.data, ana_card.len,
                     file.data, file.len, &plain, &is_signed));
    EXPECT(is_signed == 1);
    EXPECT(plain.len == strlen(message) && memcmp(plain.data, message, plain.len) == 0);

    /* The wrong sender, a changed file, and an expired card are refused. */
    rw_bytes nothing = {0};
    EXPECT(rw_decrypt(opened_secret.data, opened_secret.len, ben_card.data, ben_card.len,
                      file.data, file.len, &nothing, NULL) == RW_ERR_WRONG_SENDER);
    file.data[file.len - 1] ^= 1;
    EXPECT(rw_decrypt(opened_secret.data, opened_secret.len, NULL, 0, file.data, file.len,
                      &nothing, NULL) == RW_ERR_DECRYPTION_FAILED);
    EXPECT(rw_encrypt(cards, lens, 1, NULL, 0, (const uint8_t *)"x", 1, now + 86400,
                      &nothing) == RW_ERR_EXPIRED);

    int status = -1, reason = -1;
    CHECK(rw_card_status(ben_card.data, ben_card.len, now, &status, &reason));
    EXPECT(status == 0 && reason == 0);
    char fingerprint[80];
    CHECK(rw_fingerprint(ben_card.data, ben_card.len, fingerprint));
    EXPECT(strlen(fingerprint) == 79);

    printf("ropework %s C interface: all checks passed\n", rw_version());
    printf("Ben's fingerprint: %s\n", fingerprint);
    rw_bytes_free(ana_secret);
    rw_bytes_free(ana_card);
    rw_bytes_free(ben_secret);
    rw_bytes_free(ben_card);
    rw_bytes_free(locked);
    rw_bytes_free(opened_secret);
    rw_bytes_free(file);
    rw_bytes_free(plain);
    return 0;
}
