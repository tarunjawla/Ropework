"""Tests for the Python binding. Run after `cargo build --release -p ropework-ffi`:

    python3 bindings/python/test_ropework.py
"""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ropework  # noqa: E402


class RopeworkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ana_secret, cls.ana_card = ropework.generate_key("Ana")
        cls.ben_secret, cls.ben_card = ropework.generate_key("Ben")

    def test_round_trip_with_a_signature(self):
        data = bytes(range(256)) * 1000
        file = ropework.encrypt([self.ben_card], data, sender=self.ana_secret)
        opened, signed = ropework.decrypt(self.ben_secret, file, sender=self.ana_card)
        self.assertEqual(opened, data)
        self.assertTrue(signed)

    def test_several_recipients(self):
        file = ropework.encrypt([self.ana_card, self.ben_card], b"for two")
        for secret in (self.ana_secret, self.ben_secret):
            self.assertEqual(ropework.decrypt(secret, file), (b"for two", False))

    def test_tampering_and_wrong_senders_are_refused(self):
        file = bytearray(ropework.encrypt([self.ben_card], b"x", sender=self.ana_secret))
        with self.assertRaises(ropework.RopeworkError) as caught:
            ropework.decrypt(self.ben_secret, bytes(file), sender=self.ben_card)
        self.assertEqual(caught.exception.code, 4)
        file[-1] ^= 1
        with self.assertRaises(ropework.RopeworkError) as caught:
            ropework.decrypt(self.ben_secret, bytes(file))
        self.assertIn("damaged", str(caught.exception))

    def test_passphrases(self):
        locked = ropework.lock_secret(self.ana_secret, "correct horse")
        self.assertEqual(ropework.open_secret(locked, "correct horse"), self.ana_secret)
        with self.assertRaises(ropework.RopeworkError):
            ropework.open_secret(locked, "wrong")

    def test_expiry(self):
        now = int(time.time())
        _, card = ropework.generate_key("Short", expires=now + 60)
        self.assertEqual(ropework.card_status(card), "valid")
        self.assertEqual(ropework.card_status(card, now=now + 61), "expired")
        with self.assertRaises(ropework.RopeworkError) as caught:
            ropework.encrypt([card], b"x", now=now + 61)
        self.assertEqual(caught.exception.code, 8)

    def test_fingerprint_and_version(self):
        self.assertEqual(len(ropework.fingerprint(self.ana_card).split()), 16)
        self.assertNotEqual(ropework.fingerprint(self.ana_card), ropework.fingerprint(self.ben_card))
        self.assertRegex(ropework.version(), r"^\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
