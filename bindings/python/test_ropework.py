"""Tests for the Python binding. Run after `cargo build --release -p ropework-ffi`:

    python3 bindings/python/test_ropework.py
"""
import subprocess
import sys
import tempfile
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

    # Security audit findings (audit/SECURITY_FINDINGS.md).

    def test_an_unsigned_file_is_refused_when_a_sender_is_required(self):
        # RW-AUDIT-01: anyone can encrypt to Ben, so an unsigned file proves nothing.
        file = ropework.encrypt([self.ben_card], b"from anyone")
        with self.assertRaises(ropework.RopeworkError) as caught:
            ropework.decrypt(self.ben_secret, file, sender=self.ana_card)
        self.assertEqual(caught.exception.code, 4)

    def test_names_that_hide_or_reorder_text_are_refused(self):
        # RW-AUDIT-04.
        for name in ("Ana\u202eevil", "An\u200ba", "Ana\u2028Ben", "\ufeffAna"):
            with self.assertRaises(ropework.RopeworkError):
                ropework.generate_key(name)
        ropework.generate_key("Zoë Ångström")

    def test_files_move_between_python_and_the_command_line(self):
        binary = Path(__file__).resolve().parents[2] / "target" / "release" / "ropework"
        if not binary.exists():
            self.skipTest("build the command first: cargo build --release -p ropework-cli")
        data = b"between languages " * 5000
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for name, content in [("ana.key", self.ana_secret), ("ana.pub", self.ana_card),
                                  ("ben.key", self.ben_secret), ("ben.pub", self.ben_card)]:
                (folder / name).write_bytes(content)
            run = lambda *args, **kw: subprocess.run(  # noqa: E731
                [str(binary), *args], cwd=folder, capture_output=True, **kw)
            # Signed in Python, checked and opened by the command.
            (folder / "py.rope").write_bytes(
                ropework.encrypt([self.ben_card], data, sender=self.ana_secret))
            opened = run("decrypt", "py.rope", "--key", "ben.key", "--from", "ana.pub", "--out", "-")
            self.assertEqual(opened.returncode, 0, opened.stderr)
            self.assertEqual(opened.stdout, data)
            # Unsigned from Python: the command writes nothing to standard output.
            (folder / "unsigned.rope").write_bytes(ropework.encrypt([self.ben_card], data))
            refused = run("decrypt", "unsigned.rope", "--key", "ben.key", "--from", "ana.pub",
                          "--out", "-")
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(refused.stdout, b"")
            # Signed by the command, checked and opened in Python.
            made = run("encrypt", "-", "--to", "ben.pub", "--from", "ana.key", "--out", "rs.rope",
                       input=data)
            self.assertEqual(made.returncode, 0, made.stderr)
            file = (folder / "rs.rope").read_bytes()
            self.assertEqual(ropework.decrypt(self.ben_secret, file, sender=self.ana_card),
                             (data, True))


if __name__ == "__main__":
    unittest.main()
