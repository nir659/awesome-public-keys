"""Offline tests with throwaway keys. Run: python3 -m unittest"""
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import keys

SITE = {"name": "Example", "domain": "example.com", "keys": ["https://example.com/key.asc"]}
KEY_URL, PROOF_URL = SITE["keys"][0], "https://example.com" + keys.PROOF_PATH


class KeysTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory(prefix="apk")
        cls.fpr, cls.pub = {}, {}
        for name in ("old", "new", "thief"):
            cls.gpg("--passphrase", "", "--quick-gen-key", name, "ed25519", "sign", "never")
            listing = cls.gpg("--with-colons", "--list-keys", f"={name}").decode()
            cls.fpr[name] = next(l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr"))
            cls.pub[name] = cls.gpg("--armor", "--export", cls.fpr[name])

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--homedir", cls.home.name, "--kill", "all"])
        cls.home.cleanup()

    @classmethod
    def gpg(cls, *args, data=None):
        return subprocess.run(["gpg", "--homedir", cls.home.name, "--batch", "--quiet", *args],
                              input=data, capture_output=True, check=True).stdout

    def sign(self, text, *names):
        users = [part for name in names for part in ("-u", self.fpr[name])]
        return self.gpg("--clearsign", *users, data=text.encode())

    def line(self, name, domain="example.com"):
        return f"{domain} uses PGP key {self.fpr[name]}, 2026-12-26\n"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "README.md").write_text("top\n<!-- table -->\n<!-- /table -->\nend\n")
        self.web, self.moved = {}, {}
        self.folder = root / "sites" / "example.com"
        for patch in (mock.patch.object(keys, "ROOT", root), mock.patch.object(keys, "http_get", self.get)):
            patch.start()
            self.addCleanup(patch.stop)

    def get(self, url):
        if url not in self.web:
            raise OSError("404")
        return self.moved.get(url, url), self.web[url]

    def update(self, today, last_ok=None):
        return keys.update_site(SITE, last_ok, today)

    def record(self):
        return json.loads((self.folder / "record.json").read_text())["keys"]

    def status(self, today="2027-01-05"):
        return keys.status({"keys": self.record()}, {}, today)

    def verify(self, data, signature=None, domain="example.com"):
        file = Path(self.tmp.name) / "message"
        file.write_bytes(data)
        sig = None
        if signature:
            sig = Path(self.tmp.name) / "message.sig"
            sig.write_bytes(signature)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = keys.verify(domain, file, sig)
        return code, out.getvalue()

    # recording

    def test_first_seen_stays_and_second_run_changes_nothing(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        before = {p: p.read_bytes() for p in self.folder.rglob("*") if p.is_file()}
        self.assertEqual(self.update("2027-01-02", "2027-01-01"), [])
        self.assertEqual(before, {p: p.read_bytes() for p in self.folder.rglob("*") if p.is_file()})
        self.assertEqual(self.status(), "seen")

    def test_key_written_into_a_web_page(self):
        lines = self.pub["old"].decode().replace("\n\n", "\n&nbsp;\n").strip().replace("\n", "<br>\n")
        self.web[KEY_URL] = f"<html><p>our key:</p><p>{lines}</p></html>".encode()
        self.update("2027-01-01")
        self.assertEqual(list(self.record()), [self.fpr["old"]])

    def test_changed_key_keeps_the_old_one(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        self.web[KEY_URL] = self.pub["thief"]
        self.update("2027-01-05", "2027-01-04")
        self.assertEqual(self.record()[self.fpr["old"]]["last_seen"], "2027-01-04")
        self.assertTrue((self.folder / "old" / f"{self.fpr['old']}.asc").read_bytes())
        self.assertEqual(self.status(), "seen, changed 2027-01-05")

    def test_failed_or_empty_fetch_changes_nothing(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        before = self.record()
        for page in (None, b"<html>not found</html>"):
            self.web = {KEY_URL: page} if page else {}
            with self.assertRaises(keys.Problem):
                self.update("2027-01-02")
            self.assertEqual(self.record(), before)

    def test_junk_is_not_stored(self):
        junk = b"JUNK" * 200
        photo = Path(self.tmp.name) / "photo.jpg"
        photo.write_bytes(bytes.fromhex("ffd8ffe000104a46494600010101004800480000") + junk + b"\xff\xd9")
        self.gpg("--no-tty", "--command-fd", "0", "--edit-key", self.fpr["new"],
                 data=f"addphoto\n{photo}\ny\nsave\n".encode())
        with_photo = self.gpg("--export", self.fpr["new"])
        self.assertIn(junk, with_photo)
        proof = self.sign(self.line("new"), "new")
        self.web = {KEY_URL: with_photo, PROOF_URL: junk + b"\n" + proof + junk}
        self.update("2027-01-01")
        self.assertEqual(self.status(), "signed")
        self.assertNotIn(junk, (self.folder / "proof.txt").read_bytes())
        stored = self.gpg("--dearmor", data=(self.folder / "keys.asc").read_bytes())
        self.assertNotIn(junk, stored)
        with mock.patch.object(keys, "MAX_STORED", 10), self.assertRaises(keys.Problem):
            self.update("2027-01-02")

    def test_key_must_come_from_the_sites_own_domain(self):
        for url in ("https://evil.com/key.asc", "https://notexample.com/k", "http://example.com/k",
                    "https://example.com.evil.com/k", "https://example.com@evil.com/k"):
            with self.assertRaises(keys.Problem):
                keys.fetch(url, "example.com")
        self.web[KEY_URL], self.moved[KEY_URL] = self.pub["thief"], "https://evil.com/key.asc"
        with self.assertRaises(keys.Problem):
            self.update("2027-01-01")

    # proofs

    def test_signed_proof(self):
        self.web = {KEY_URL: self.pub["old"], PROOF_URL: self.sign(self.line("old"), "old")}
        self.update("2027-01-01")
        self.assertEqual(self.status(), "signed")
        self.web[keys.DNS_URL + "example.com"] = json.dumps(
            {"Answer": [{"data": f'"openpgp4fpr:{self.fpr["old"]}"'}]}).encode()
        self.update("2027-01-02")
        self.assertEqual(self.status(), "signed + dns")

    def test_bad_proofs_prove_nothing(self):
        good = self.sign(self.line("old"), "old")
        for proof in (self.sign(self.line("old", "other.com"), "old"),   # copied from another site
                      self.sign(self.line("old"), "thief"),              # signed by the wrong key
                      good.replace(b"2026", b"2027"),                    # edited after signing
                      self.line("old").encode() + self.sign("hello\n", "old")):  # claim outside the signature
            self.web = {KEY_URL: self.pub["old"], PROOF_URL: proof}
            self.update("2027-01-01")
            self.assertEqual(self.status(), "seen")

    def test_old_key_vouches_for_the_new_one(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        self.web = {KEY_URL: self.pub["new"], PROOF_URL: self.sign(self.line("new"), "old", "new")}
        self.update("2027-01-05", "2027-01-04")
        self.assertEqual(self.record()[self.fpr["new"]]["vouched_by"], [self.fpr["old"]])
        self.assertEqual(self.status(), "signed")

    def test_thief_signing_alone_still_shows_as_changed(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        self.web = {KEY_URL: self.pub["thief"], PROOF_URL: self.sign(self.line("thief"), "thief")}
        self.update("2027-01-05", "2027-01-04")
        self.assertEqual(self.status(), "signed, changed 2027-01-05")

    # verify

    def test_verify(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        signed = self.sign("hello\n", "old")
        code, out = self.verify(b"FAKE NEWS\n" + signed)
        self.assertEqual(code, 0)
        self.assertNotIn("FAKE NEWS", out)
        self.assertNotIn("\x1b", self.verify(self.sign("\x1b[31mred\n", "old"))[1])
        self.assertEqual(self.verify(signed.replace(b"hello", b"hullo"))[0], 1)
        self.assertEqual(self.verify(self.sign("hello\n", "thief"))[0], 1)
        self.assertEqual(self.verify(b"no signature")[0], 2)
        self.assertEqual(self.verify(signed, domain="unlisted.com")[0], 2)
        detached = self.gpg("--detach-sign", "-u", self.fpr["old"], data=b"file")
        self.assertEqual(self.verify(b"file", detached)[0], 0)
        self.assertEqual(self.verify(b"fil3", detached)[0], 1)
        self.web[KEY_URL] = self.pub["new"]
        self.update("2027-01-05", "2027-01-04")
        self.assertEqual(self.verify(signed)[0], 3)

    def test_table(self):
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        keys.write_readme()
        keys.write_readme()
        text = (keys.ROOT / "README.md").read_text()
        self.assertEqual(text.count("| [Example]"), 1)
        self.assertIn(keys.spaced(self.fpr["old"]), text)
        self.assertTrue(text.startswith("top\n") and text.endswith("end\n"))


    def test_a_note_shows_in_the_table_and_in_verify_and_can_be_removed(self):
        self.web[KEY_URL] = self.pub["old"]
        noted = {**SITE, "note": "keys reported stolen", "note_url": "https://example.com/news"}
        keys.update_site(noted, None, "2026-12-26")
        record = json.loads((self.folder / "record.json").read_text())
        self.assertIn("**Note:** keys reported stolen ([source](https://example.com/news))", keys.status(record, {}, "2026-12-27"))
        file = Path(self.tmp.name) / "message"
        file.write_bytes(self.sign("hello\n", "old"))
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            self.assertEqual(keys.verify("example.com", file, None), 0)
        self.assertTrue(said.getvalue().startswith("NOTE: keys reported stolen"))
        self.update("2026-12-27")
        self.assertNotIn("Note", keys.status(json.loads((self.folder / "record.json").read_text()), {}, "2026-12-27"))

if __name__ == "__main__":
    unittest.main()
