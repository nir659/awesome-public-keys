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
REAL_GET = keys.http_get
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
        for patch in (mock.patch.object(keys, "ROOT", root), mock.patch.object(keys, "RETRY_WAITS", (0, 0)), mock.patch.object(keys, "http_get", self.get)):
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

    def test_other_ways_pages_write_a_key(self):
        plain = self.pub["old"].decode().strip()
        for page in (f"<pre><code>{plain}</code></pre>",                                # starts mid-line
                     "<code>" + plain.replace("\n\n", "\n").replace("\n", "<br>"),      # no line breaks, no gap
                     "<p>" + plain.replace("\n", "</p><p>") + "</p>",
                     '<script>"' + plain.replace("\n", "\\n") + '"</script>',
                     plain.replace("\n\n", "\nComment: Joe <joe@example.com>\nsecond line, no colon\n\n", 1)):
            with keys.Ring(keys.from_page(page.encode())) as ring:
                self.assertEqual(list(ring.keys()), [self.fpr["old"]])

    def test_expired_and_revoked_keys_are_marked(self):
        def key(expires=None, revoked=False):
            return {"first_seen": "2027-01-01", "expires": expires, "revoked": revoked}
        past, live, revoked = key("2027-01-02"), key("2028-01-01"), key(revoked=True)
        for found, words in (([past], "seen, expired"), ([revoked], "seen, revoked"),
                             ([past, revoked], "seen, expired"), ([past, live], "seen")):
            record = {"keys": dict(enumerate(found))}
            self.assertEqual(keys.status(record, {}, "2027-01-05"), words)

    def test_browser_sites_wait_for_a_saved_page(self):
        (keys.ROOT / "sites.toml").write_text(
            f'[[site]]\nname = "Example"\ndomain = "example.com"\nkeys = ["{KEY_URL}"]\nbrowser = true\n')
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(keys, "http_get", REAL_GET), \
                mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            keys.update([])
            self.assertFalse(self.folder.exists())
            for final, stored in (("https://evil.com/key.asc", False), (KEY_URL, True)):
                with mock.patch.dict(keys.SAVED_PAGES, {KEY_URL: [final, self.pub["old"].decode()]}):
                    keys.update([])
                self.assertEqual(self.folder.exists(), stored)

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

    def run_all(self, *domains):
        """A run over several sites. Returns the commit message."""
        (keys.ROOT / "sites.toml").write_text("".join(
            f'[[site]]\nname = "{d}"\ndomain = "{d}"\nkeys = ["https://{d}/key.asc"]\n' for d in domains))
        message = Path(self.tmp.name) / "message.txt"
        with contextlib.redirect_stdout(io.StringIO()):
            keys.update([], message)
        return message.read_text()

    def test_commit_message_says_what_changed(self):
        self.web = {f"https://{d}/key.asc": self.pub["old"] for d in ("a.com", "b.com")}
        self.assertIn("a.com: new key " + self.fpr["old"], self.run_all("a.com", "b.com"))
        self.assertEqual(self.run_all("a.com", "b.com"), "check, no key changes\n")
        self.web["https://b.com/key.asc"] = self.pub["thief"]
        text = self.run_all("a.com", "b.com")
        self.assertTrue(text.startswith("check, changes at b.com\n\n"))
        self.assertIn(f"key gone from the site {self.fpr['old']}", text)

    def test_a_new_end_date_and_a_revocation_are_changes(self):
        self.gpg("--passphrase", "", "--quick-gen-key", "extended", "ed25519", "sign", "2028-01-01")
        listing = self.gpg("--with-colons", "--list-keys", "=extended").decode()
        key = next(l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr"))
        self.web[KEY_URL] = self.gpg("--armor", "--export", key)
        self.update("2027-01-01")
        self.gpg("--faked-system-time", "20270601T000000!", "--quick-set-expire", key, "2030-01-01")
        self.web[KEY_URL] = self.gpg("--armor", "--export", key)
        log = self.update("2027-06-02")
        self.assertEqual(len(log), 1)
        self.assertRegex(log[0], "end date is now (2029-12-31|2030-01-01) for " + key)
        certificate = Path(self.home.name) / "openpgp-revocs.d" / f"{key}.rev"
        with keys.Ring(self.web[KEY_URL], certificate.read_text().replace(":-----BEGIN", "-----BEGIN").encode()) as ring:
            self.web[KEY_URL] = ring.export()
        self.assertEqual(self.update("2027-06-03"), [f"key revoked {key}"])
        self.assertEqual(self.update("2027-06-04"), [])

    def test_a_failed_site_gets_more_tries(self):
        tries = []
        def flaky(url):
            tries.append(url)
            if tries.count(KEY_URL) < 3:
                raise OSError("timed out")
            return self.get(url)
        self.web[KEY_URL] = self.pub["old"]
        with mock.patch.object(keys, "http_get", flaky):
            self.run_all("example.com")
        self.assertNotIn("problem", json.loads((keys.ROOT / "checked.json").read_text())["example.com"])

    def test_our_own_outage_is_not_blamed_on_the_sites(self):
        self.web = {f"https://{d}/key.asc": self.pub["old"] for d in ("a.com", "b.com", "c.com")}
        self.run_all("a.com", "b.com", "c.com")
        before = (keys.ROOT / "checked.json").read_bytes()
        self.web = {"https://a.com/key.asc": self.pub["old"]}
        with self.assertRaises(keys.Problem):
            self.run_all("a.com", "b.com", "c.com")
        self.assertEqual((keys.ROOT / "checked.json").read_bytes(), before)

    def test_a_page_the_browser_could_not_get_counts_as_failed(self):
        with mock.patch.object(keys, "http_get", REAL_GET), mock.patch.dict(keys.SAVED_PAGES, {KEY_URL: None}):
            with self.assertRaisesRegex(keys.Problem, "even in a browser"):
                self.update("2027-01-01")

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

    def test_key_details(self):
        self.gpg("--passphrase", "", "--quick-gen-key", "Joe: Bloggs <joe@example.com>", "rsa1024", "sign", "never")
        self.gpg("--passphrase", "", "--quick-gen-key", "only@example.com", "future-default", "default", "never")
        self.web[KEY_URL] = self.gpg("--armor", "--export", "joe@example.com", "only@example.com")
        self.web["https://example.com/2.asc"] = self.pub["old"]
        site = {**SITE, "keys": [KEY_URL, "https://example.com/2.asc"], "use": ["signs releases", "contact"]}
        keys.update_site(site, None, "2027-01-01")
        self.assertNotIn("@", (self.folder / "record.json").read_text())
        found = {info["algorithm"]: info for info in self.record().values() if info["name"] != "old"}
        self.assertEqual((found["RSA 1024"]["name"], found["RSA 1024"]["can"]), ("Joe: Bloggs", ["sign"]))
        self.assertEqual((found["EdDSA ed25519"]["name"], found["EdDSA ed25519"]["can"]), (None, ["sign", "encrypt"]))
        self.assertEqual(self.record()[self.fpr["old"]]["use"], "contact")
        self.assertIn("` RSA 1024 (weak), signs releases", self.table())

    def test_categories(self):
        block = f'[[site]]\nname = "Example"\ndomain = "example.com"\nkeys = ["{KEY_URL}"]\ncategory = "Chat & email"\n'
        toml = keys.ROOT / "sites.toml"
        toml.write_text('categories = ["VPNs", "Chat & email"]\n' + block)
        self.web[KEY_URL] = self.pub["old"]
        keys.update_site(keys.load_sites()[0], None, "2027-01-01")
        text = self.table()
        self.assertIn("[Chat & email](#chat--email) (1)", text)
        self.assertIn("### Chat & email", text)
        self.assertNotIn("VPNs", text)
        for broken in ('categories = ["VPNs"]\n' + block, 'categories = ["Chat & email"]\n' + block + 'use = ["a", "b"]\n'):
            toml.write_text(broken)
            with self.assertRaises(keys.Problem):
                keys.load_sites()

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

    # archives and revocations

    def copy(self, name, stamp, original="http://www.example.com/old.asc", landed=None):
        self.web[f"https://web.archive.org/web/{stamp}id_/{original}"] = self.pub[name]
        if landed:
            self.moved[f"https://web.archive.org/web/{stamp}id_/{original}"] = landed
        return keys.add_copy(SITE, f"https://web.archive.org/web/{stamp}/{original}")

    def table(self):
        keys.write_readme()
        return (keys.ROOT / "README.md").read_text()

    def test_archived_copies(self):
        self.web[KEY_URL] = self.pub["new"]
        self.update("2027-01-01")
        record = (self.folder / "record.json").read_bytes()
        self.copy("old", "20190301000000")
        self.assertIn("old, [2019-03-01](https://web.archive.org/web/20190301000000/", self.table())
        self.assertIn("(one copy)", self.table())
        self.assertIn("single one", self.verify(self.sign("hello\n", "old"))[1])
        self.copy("old", "20190310000000")
        self.assertIn("(one copy)", self.table())   # nine days apart is still one bad week
        self.copy("old", "20200301000000")
        self.copy("new", "20210301000000")
        self.copy("new", "20260301000000")
        self.assertNotIn("(one copy)", self.table())
        self.assertIn("archived [2021-03-01]", self.table())
        self.assertEqual((self.folder / "record.json").read_bytes(), record)   # our own sightings stay apart
        code, out = self.verify(self.sign("hello\n", "old"))
        self.assertEqual(code, 3)
        self.assertIn("only known from archived copies", out)
        self.assertEqual(self.verify(self.sign("hello\n", "new"))[0], 0)
        self.assertEqual(self.verify(self.sign("hello\n", "thief"))[0], 1)

    def test_an_older_copy_does_not_undo_a_newer_one(self):
        self.gpg("--passphrase", "", "--quick-gen-key", "renewed", "ed25519", "sign", "2028-01-01")
        listing = self.gpg("--with-colons", "--list-keys", "=renewed").decode()
        renewed = next(l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr"))
        first = self.gpg("--armor", "--export", renewed)
        self.gpg("--faked-system-time", "20270601T000000!", "--quick-set-expire", renewed, "2030-01-01")
        with mock.patch.dict(self.pub, {"first": first, "later": self.gpg("--armor", "--export", renewed)}):
            for name, stamp in (("later", "20270701000000"), ("first", "20270101000000")):
                self.copy(name, stamp)
        past = json.loads((self.folder / "archive.json").read_text())
        self.assertGreater(past[renewed]["expires"], "2029")

    def test_archive_links_must_be_copies_of_the_site(self):
        for link in ("https://evil.com/web/20190301000000/https://example.com/key.asc",
                     "https://web.archive.org/web/20190301000000/https://evil.com/key.asc",
                     "https://web.archive.org/web/20190301000000/https://notexample.com/key.asc"):
            with self.assertRaises(keys.Problem):
                keys.add_copy(SITE, link)
        with self.assertRaises(keys.Problem):   # the archive swapped in another date
            self.copy("old", "20190301000000", landed="https://web.archive.org/web/20250101000000id_/x")
        self.assertFalse((self.folder / "archive.json").exists())

    def test_revoked_on_a_keyserver(self):
        (keys.ROOT / "sites.toml").write_text(
            f'[[site]]\nname = "Example"\ndomain = "example.com"\nkeys = ["{KEY_URL}"]\n')
        self.web[KEY_URL] = self.pub["old"]
        self.update("2027-01-01")
        self.copy("thief", "20190301000000")
        certificate = Path(self.home.name) / "openpgp-revocs.d" / f"{self.fpr['old']}.rev"
        revocation = certificate.read_text().replace(":-----BEGIN", "-----BEGIN").encode()
        wrong = Path(self.home.name) / "openpgp-revocs.d" / f"{self.fpr['new']}.rev"
        with contextlib.redirect_stdout(io.StringIO()), mock.patch("time.sleep"):
            self.web[keys.KEYSERVERS[0] + self.fpr["old"]] = wrong.read_text().replace(":-----BEGIN", "-----BEGIN").encode()
            keys.check_revoked()
            self.assertEqual(self.status(), "seen")      # someone else's revocation does nothing
            self.web[keys.KEYSERVERS[0] + self.fpr["old"]] = revocation
            keys.check_revoked()
        self.assertEqual(self.status(), "seen, revoked")
        with contextlib.redirect_stdout(io.StringIO()), mock.patch("time.sleep"):
            thief = Path(self.home.name) / "openpgp-revocs.d" / f"{self.fpr['thief']}.rev"
            self.web[keys.KEYSERVERS[1] + self.fpr["thief"]] = thief.read_text().replace(":-----BEGIN", "-----BEGIN").encode()
            keys.check_revoked()
        self.assertIn("` revoked, old, [2019-03-01]", self.table())
        self.assertEqual(self.verify(self.sign("hello\n", "thief"))[0], 1)
        code, out = self.verify(self.sign("hello\n", "old"))
        self.assertEqual((code, "revoked" in out), (1, True))
        self.update("2027-01-02")
        self.assertEqual(self.status(), "seen, revoked")   # the next check doesn't forget it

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
