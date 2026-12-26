#!/usr/bin/env python3
"""Collect the PGP keys that websites publish, and check signatures against them.

  keys.py update [domain ...]          fetch keys, record changes, rebuild the table
  keys.py update --pages saved.json    same, using pages saved from a browser for sites that block scripts
  keys.py update --message file        also write what changed to a file, for the commit message
  keys.py archive links.txt            add the keys found in archived copies of a site (one "domain link" per line)
  keys.py revoked                      ask keyservers whether any listed key was revoked
  keys.py verify domain file [sig]     was this file signed by a key the site published?
  keys.py readme                       rebuild the table only

Needs Python 3.11+ and gpg. No other packages.
"""
import argparse
import hashlib
import html
import http.client
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parent

# Settings. Anything likely to change lives here.
PROOF_PATH = "/.well-known/pgp-proof.txt"
DNS_URL = "https://dns.google/resolve?type=TXT&name="
DNS_PREFIX = "openpgp4fpr:"
ARCHIVES = {  # how each web archive writes its links, and where the untouched file is
    "archive.org": (r"https://web\.archive\.org/web/(\d{14})/(https?://.+)", "https://web.archive.org/web/{0}id_/{1}"),
    "arquivo.pt": (r"https://arquivo\.pt/wayback/(\d{14})/(https?://.+)", "https://arquivo.pt/noFrame/replay/{0}id_/{1}"),
}
APART = 60                   # days between two copies before a key's past counts as confirmed
ALGORITHMS = {"1": "RSA", "17": "DSA", "19": "ECDSA", "22": "EdDSA"}  # numbers from the OpenPGP standard
ABILITIES = {"s": "sign", "e": "encrypt", "a": "log in"}
WEAK_BELOW = 2048            # RSA and DSA keys under this many bits are marked weak
OTHER = "Other"              # heading for sites without a category
KEYSERVERS = ["https://keys.openpgp.org/vks/v1/by-fingerprint/",
              "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x"]
MAX_BYTES = 10_000_000       # largest file it will download
MAX_STORED = 2_500_000       # largest key file it will keep for one site
MAX_PROOF = 20_000           # largest proof file it will read
TIMEOUT = 40
RETRY_WAITS = (30, 300)      # seconds before sites that failed are tried again. Named domains get only the first
MAX_SHOWN = 6  # sites with more keys than this show a count in the table
USER_AGENT = "awesome-public-keys (key archive)"

DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
KEY_BLOCK = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", re.S)
BASE64 = re.compile(r"[A-Za-z0-9+/=]+")
SIGNED_BLOCK = re.compile(rb"-----BEGIN PGP SIGNED MESSAGE-----.*?-----END PGP SIGNATURE-----", re.S)
PROOF_LINE = re.compile(r"^(\S+) uses PGP key ([0-9A-Fa-f ]{40,60}?)(?:,.*)?$", re.M)


FETCH_ERRORS = (OSError, ValueError, http.client.HTTPException)
SAVED_PAGES = {}  # {url: [final url, text]}, or None if the browser got no key. Filled by --pages


class Problem(Exception):
    """Something the user or the log should see as one line."""


# --- fetching ---------------------------------------------------------------

def http_get(url):
    """Return (final url, body)."""
    if url in SAVED_PAGES:
        if not SAVED_PAGES[url]:
            raise OSError("no key on the page, even in a browser")
        final, text = SAVED_PAGES[url]
        return final, text.encode()
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as reply:
        body = reply.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise Problem(f"file too big: {url}")
        return reply.url, body


def on_domain(url, domain):
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and (host == domain or host.endswith("." + domain))


def fetch(url, domain):
    """Fetch a file that must live on the site's own domain, before and after redirects."""
    if not on_domain(url, domain):
        raise Problem(f"not an https address on {domain}: {url}")
    try:
        final, body = http_get(url)
    except FETCH_ERRORS as error:
        raise Problem(f"{url}: {error}") from error
    if not on_domain(final, domain):
        raise Problem(f"{url} redirects off {domain}, to {final}")
    return body


def wkd_urls(address):
    """Web Key Directory addresses for an email, advanced method first."""
    local, _, host = address.partition("@")
    number = int.from_bytes(hashlib.sha1(local.lower().encode()).digest(), "big")
    letters = "ybndrfg8ejkmcpqxot1uwisza345h769"
    name = "".join(letters[(number >> shift) & 31] for shift in range(155, -1, -5))
    tail = f"hu/{name}?l={quote(local)}"
    return [f"https://openpgpkey.{host}/.well-known/openpgpkey/{host}/{tail}",
            f"https://{host}/.well-known/openpgpkey/{tail}"]


def from_page(data):
    """Pull the keys out of a web page, where HTML can sit around and between the lines."""
    blocks = KEY_BLOCK.findall(data.decode(errors="replace"))
    if not blocks:
        return data
    clean = []
    for block in blocks:
        # "\\n" is a line break inside a script's text; base64 never has a backslash.
        text = html.unescape(re.sub(r"<[^>]+>|\\n", "\n", block))
        first, body, last = text[:36], text[36:-34].splitlines(), text[-34:]
        lines = [line.strip() for line in body if BASE64.fullmatch(line.strip())]  # drops headers and gaps
        clean += [first, "", *lines, last]
    return "\n".join([*clean, ""]).encode()


def fetch_source(source, domain):
    """A source is a link to a key file, or an email address looked up on the domain."""
    if "@" not in source or "://" in source:
        return fetch(source, domain)
    problem = None
    for url in wkd_urls(source):
        try:
            return fetch(url, domain)
        except Problem as error:
            problem = error
    raise problem


def txt_records(domain):
    try:
        reply = json.loads(http_get(DNS_URL + quote(domain))[1])
    except (*FETCH_ERRORS, Problem):
        return []
    return [answer.get("data", "").strip('"') for answer in reply.get("Answer", [])]


def plain_name(user_id):
    """The name on a key, without the email address. Whoever made the key typed it, so it proves nothing."""
    text = re.sub(r"\\x([0-9a-f]{2})", lambda code: chr(int(code[1], 16)), user_id)
    text = " ".join(re.sub(r"<[^>]*>|\S+@\S+", "", text).split())
    return "".join(c for c in text if c.isprintable()).strip() or None


# --- gpg --------------------------------------------------------------------

class Ring:
    """A throwaway gpg keyring, so nothing touches the user's own keys."""

    def __init__(self, *blobs):
        self.home = tempfile.TemporaryDirectory(prefix="apk")
        for blob in blobs:
            self.gpg("--import", data=blob)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.home.cleanup()

    def gpg(self, *args, data=None):
        return subprocess.run(
            ["gpg", "--homedir", self.home.name, "--batch", "--no-tty", "--no-autostart",
             "--trust-model", "always", *args], input=data, capture_output=True)

    def keys(self):
        """{fingerprint: details} for every primary key."""
        def day(value):
            return datetime.fromtimestamp(int(value), timezone.utc).date().isoformat() if value else None
        found, current, new = {}, {}, False
        listing = self.gpg("--list-keys", "--with-colons").stdout.decode(errors="replace")
        for fields in (line.split(":") for line in listing.splitlines()):
            if fields[0] == "pub":
                kind = ALGORITHMS.get(fields[3], f"type {fields[3]}")
                current, new = {"created": day(fields[5]), "expires": day(fields[6]),
                                "revoked": fields[1] == "r", "can": [], "name": None,
                                "algorithm": f"{kind} {fields[16] or fields[2]}"}, True
            elif fields[0] == "fpr" and new:
                found[fields[9]], new = current, False
            elif fields[0] == "uid" and not current["name"]:
                current["name"] = plain_name(fields[9])
            if fields[0] == "pub" or fields[0] == "sub" and fields[1] != "r":
                current["can"] = [word for letter, word in ABILITIES.items()
                                  if letter in fields[11] or word in current["can"]]
        return found

    def export(self, *fingerprints):
        """Clean copies of the keys: no photos, no signatures by other people."""
        return self.gpg("--armor", "--export-options", "export-minimal,no-export-attributes",
                        "--export", *fingerprints).stdout

    def check(self, file, signature=None):
        """Return (signed text, [(fingerprint or key id, gpg's verdict)])."""
        args = ["--verify", str(signature), str(file)] if signature else ["--decrypt", str(file)]
        result = self.gpg("--status-fd", "2", *args)
        signers, verdict = [], None
        for line in result.stderr.decode(errors="replace").splitlines():
            if not line.startswith("[GNUPG:] "):
                continue
            word, *rest = line.split()[1:]
            if word in ("GOODSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG"):
                verdict = word
            elif word == "VALIDSIG":
                signers.append((rest[-1], verdict))  # last field: the primary key
            elif word in ("BADSIG", "ERRSIG"):
                signers.append((rest[0], word))
        return result.stdout, signers


# --- records ----------------------------------------------------------------

def load(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def load_sites():
    config = tomllib.loads((ROOT / "sites.toml").read_text())
    sites, seen = config["site"], set()
    for site in sites:
        if site.get("category", OTHER) not in [*config.get("categories", []), OTHER]:
            raise Problem(f"unknown category in sites.toml: {site['category']}")
        if isinstance(site.get("use"), list) and len(site["use"]) != len(site["keys"]):
            raise Problem(f"{site['domain']}: \"use\" needs one entry per link")
        if not DOMAIN.fullmatch(site["domain"]) or site["domain"] in seen:
            raise Problem(f"bad or repeated domain in sites.toml: {site['domain']}")
        seen.add(site["domain"])
    return sites


def known_keys(folder):
    """Every key file kept for a site: current first, then old ones, archived ones and revocations."""
    files = [folder / "keys.asc", *sorted((folder / "old").glob("*.asc")),
             *sorted((folder / "archived").glob("*.asc")), *sorted((folder / "revoked").glob("*.asc"))]
    return [file.read_bytes() for file in files if file.exists()]


def read_proof(domain, text, blobs):
    """{fingerprint: [other signers]} for each key that signed a line naming this domain."""
    with Ring(*blobs) as ring, tempfile.NamedTemporaryFile() as file:
        file.write(text)
        file.flush()
        signed, signers = ring.check(file.name)
    if any(verdict == "BADSIG" for _, verdict in signers):
        return {}
    good = {key for key, verdict in signers if verdict == "GOODSIG"}
    lines = PROOF_LINE.findall(signed.decode(errors="replace").replace("\r", ""))
    named = {key.replace(" ", "").upper() for name, key in lines if name.lower() == domain}
    return {key: sorted(good - {key}) for key in named & good}


def update_site(site, last_ok, today):
    """Fetch one site and write its folder. Raises Problem without touching anything."""
    domain, folder = site["domain"], ROOT / "sites" / site["domain"]
    blobs = [from_page(fetch_source(source, domain)) for source in site["keys"]]
    with Ring(*blobs) as ring:
        found, armor = ring.keys(), ring.export()
    uses = site.get("use", "")
    for blob, use in zip(blobs, uses if isinstance(uses, list) else [uses] * len(blobs)):
        with Ring(blob) as ring:
            for fingerprint in ring.keys():
                found[fingerprint]["use"] = use or None
    if not found:
        raise Problem("the page loaded but had no usable key in it")
    if len(armor) > MAX_STORED:
        raise Problem(f"too much key data to keep: {len(armor)} bytes")

    record = load(folder / "record.json", {"keys": {}})
    record.update(name=site["name"], domain=domain, sources=site["keys"])
    for field in ("note", "note_url", "browser", "category"):
        record.pop(field, None)
        if site.get(field):
            record[field] = site[field]
    keys, log = record["keys"], []
    old_blobs = known_keys(folder)

    for fingerprint, details in found.items():
        if fingerprint not in keys:
            keys[fingerprint] = {"first_seen": today}
            log.append(f"new key {fingerprint}")
        elif "last_seen" in keys[fingerprint]:
            del keys[fingerprint]["last_seen"]
            (folder / "old" / f"{fingerprint}.asc").unlink(missing_ok=True)
            log.append(f"key is back {fingerprint}")
        elif details["expires"] != keys[fingerprint].get("expires"):
            log.append(f"end date is now {details['expires'] or 'never'} for {fingerprint}")
        if details["revoked"] and keys[fingerprint].get("revoked") is False:
            log.append(f"key revoked {fingerprint}")
        keys[fingerprint].update(details)

    gone = [key for key in keys if key not in found and "last_seen" not in keys[key]]
    if gone:
        (folder / "old").mkdir(exist_ok=True)
        with Ring(*old_blobs) as ring:
            for fingerprint in gone:
                (folder / "old" / f"{fingerprint}.asc").write_bytes(ring.export(fingerprint))
                keys[fingerprint]["last_seen"] = last_ok or keys[fingerprint]["first_seen"]
                log.append(f"key gone from the site {fingerprint}")

    try:
        page = fetch(f"https://{domain}{PROOF_PATH}", domain)
        block = SIGNED_BLOCK.search(page) if len(page) <= MAX_PROOF else None
        text = block.group() + b"\n" if block else b""
        proof = read_proof(domain, text, [armor, *old_blobs]) if text else {}
    except Problem:
        proof = {}
    proof = {key: others for key, others in proof.items() if key in found}
    if proof:
        dns = {record.replace(" ", "").upper() for record in txt_records(domain)}
        for fingerprint, others in proof.items():
            entry = keys[fingerprint]
            entry.setdefault("signed", today)
            if (DNS_PREFIX + fingerprint).upper() in dns:
                entry.setdefault("dns", today)
            older = [key for key in others if key in keys
                     and keys[key]["first_seen"] < entry["first_seen"]]
            if older:
                entry["vouched_by"] = older
        (folder / "proof.txt").parent.mkdir(parents=True, exist_ok=True)
        (folder / "proof.txt").write_bytes(text)

    save(folder / "record.json", record)
    (folder / "keys.asc").write_bytes(armor)
    return log


def commit_message(changes):
    """{domain: what changed} as a commit message, so the history can be read without opening a diff."""
    if not changes:
        return "check, no key changes\n"
    names = list(changes) if len(changes) <= 3 else [*list(changes)[:2], f"{len(changes) - 2} more"]
    return "\n".join([f"check, changes at {', '.join(names)}", "",
                      *[f"{domain}: {text}" for domain, text in changes.items()], ""])


def update(only, message=None):
    sites = [site for site in load_sites() if not only or site["domain"] in only]
    if not sites:
        raise Problem("none of those domains are in sites.toml")
    skipped = [site for site in sites if site.get("browser") and not set(site["keys"]) <= set(SAVED_PAGES)]
    for site in skipped:
        print(f"{site['domain']}: skipped, needs a page saved from a browser")
    sites = [site for site in sites if site not in skipped]
    today = datetime.now(timezone.utc).date().isoformat()
    checked = load(ROOT / "checked.json", {})

    def run(site):
        try:
            return update_site(site, checked.get(site["domain"], {}).get("ok"), today), None
        except Problem as problem:
            return [], str(problem)

    results = {}
    with ThreadPoolExecutor(8) as pool:
        for wait in (0, *(RETRY_WAITS[:1] if only else RETRY_WAITS)):
            todo = [site for site in sites if results.get(site["domain"], ([], "not tried"))[1]]
            if todo:
                time.sleep(wait)
                results.update(zip([site["domain"] for site in todo], pool.map(run, todo)))

    changes, failed = {}, 0
    for site in sites:
        (log, problem), state = results[site["domain"]], checked.setdefault(site["domain"], {})
        state.pop("problem", None)
        if problem:
            state["problem"] = problem
            failed += 1
        else:
            state["ok"] = today
        shown = ", ".join(log if len(log) <= MAX_SHOWN else [f"{len(log)} key changes"])
        if shown:
            changes[site["domain"]] = shown
        print(f"{site['domain']}: {problem or shown or 'no change'}")
    print(f"{len(sites) - failed} of {len(sites)} sites checked")
    if len(sites) > 1 and failed > len(sites) / 2:
        raise Problem("more than half the sites failed, so it's probably our connection. Not marking them unreachable")
    save(ROOT / "checked.json", checked)
    write_readme()
    if message:
        message.write_text(commit_message(changes))
    return 1 if sites and failed == len(sites) else 0


# --- archives and revocations -----------------------------------------------

def add_copy(site, link):
    """Record the keys in one archived copy. Returns a line for the log."""
    domain, folder = site["domain"], ROOT / "sites" / site["domain"]
    for archive, (pattern, untouched) in ARCHIVES.items():
        match = re.fullmatch(pattern, link)
        if match:
            break
    else:
        raise Problem(f"not a link to a known archive: {link}")
    stamp, original = match.groups()
    host = (urlsplit(original).hostname or "").lower()
    if host != domain and not host.endswith("." + domain):
        raise Problem(f"not a copy of {domain}: {link}")
    day = datetime.strptime(stamp, "%Y%m%d%H%M%S").date().isoformat()
    try:
        final, body = http_get(untouched.format(stamp, original))
    except FETCH_ERRORS as error:
        raise Problem(f"{link}: {error}") from error
    if stamp not in final:
        raise Problem(f"{archive} sent a copy from another date: {final}")
    current = load(folder / "record.json", {"keys": {}})["keys"]
    past = load(folder / "archive.json", {})
    with Ring(from_page(body)) as ring:
        found = ring.keys()
        for fingerprint in found:
            entry = past.setdefault(fingerprint, {"copies": []})
            if fingerprint not in current:
                kept = folder / "archived" / f"{fingerprint}.asc"
                kept.parent.mkdir(parents=True, exist_ok=True)
                # merged, so an older copy can't undo what a newer one says
                with Ring(ring.export(fingerprint), *([kept.read_bytes()] if kept.exists() else [])) as merged:
                    entry.update(merged.keys()[fingerprint])
                    kept.write_bytes(merged.export(fingerprint))
            copy = {"archive": archive, "date": day, "link": link}
            if copy not in entry["copies"]:
                entry["copies"] = sorted([*entry["copies"], copy], key=lambda item: (item["date"], item["link"]))
    if not found:
        raise Problem(f"no usable key in {link}")
    save(folder / "archive.json", past)
    return f"{domain}: {day} {', '.join(found) if len(found) <= MAX_SHOWN else f'{len(found)} keys'}"


def archive(file):
    sites = {site["domain"]: site for site in load_sites()}
    failed = 0
    for line in filter(None, map(str.strip, file.read_text().splitlines())):
        domain, _, link = line.partition(" ")
        try:
            if domain not in sites:
                raise Problem(f"{domain} is not in sites.toml")
            print(add_copy(sites[domain], link.strip()))
        except Problem as problem:
            failed += 1
            print(f"skipped: {problem}")
    write_readme()
    return 1 if failed else 0


def confirmed(copies):
    """Two copies far enough apart, or from two archives. One copy could be a hacked day."""
    days = [date.fromisoformat(copy["date"]) for copy in copies]
    return (max(days) - min(days)).days >= APART or len({copy["archive"] for copy in copies}) > 1


def check_revoked():
    """Only a key's owner can revoke it, and gpg checks that, so the keyserver needn't be trusted."""
    today = datetime.now(timezone.utc).date().isoformat()
    for site in load_sites():
        folder = ROOT / "sites" / site["domain"]
        record, past = load(folder / "record.json", {"keys": {}}), load(folder / "archive.json", {})
        found = False
        with Ring(*known_keys(folder)) as ours:
            known = ours.keys()
            for fingerprint, info in [*record["keys"].items(), *past.items()]:
                if fingerprint not in known or info.get("revoked") or "revoked_on_keyserver" in info:
                    continue
                if known[fingerprint]["revoked"]:  # a run that was cut off before saving
                    info["revoked_on_keyserver"], found = today, True
                    continue
                for server in KEYSERVERS:
                    time.sleep(1)
                    try:
                        answer = http_get(server + fingerprint)[1]
                    except (*FETCH_ERRORS, Problem):
                        continue
                    with Ring(ours.export(fingerprint), answer) as ring:
                        if not ring.keys().get(fingerprint, {}).get("revoked"):
                            continue
                        (folder / "revoked").mkdir(exist_ok=True)
                        (folder / "revoked" / f"{fingerprint}.asc").write_bytes(ring.export(fingerprint))
                    info["revoked_on_keyserver"], found = today, True
                    print(f"{site['domain']}: {fingerprint} was revoked")
                    break
        if found and record["keys"]:
            save(folder / "record.json", record)
        if found and past:
            save(folder / "archive.json", past)
    write_readme()
    return 0


# --- table ------------------------------------------------------------------

def ended(info, today):
    """"revoked", "expired" or "" for one key."""
    if info.get("revoked") or info.get("revoked_on_keyserver"):
        return "revoked"
    return "expired" if (info.get("expires") or "9999") <= today else ""


def status(record, state, today):
    live = {key: info for key, info in record["keys"].items() if "last_seen" not in info}
    start = min(info["first_seen"] for info in record["keys"].values())
    words = []
    if all("signed" in info for info in live.values()):
        words.append("signed + dns" if all("dns" in info for info in live.values()) else "signed")
    else:
        words.append("seen")
    changes = [info["first_seen"] for info in live.values()
               if info["first_seen"] > start and "vouched_by" not in info]
    if changes:
        words.append(f"changed {max(changes)}")
    ends = [ended(info, today) for info in live.values()]
    if all(ends):
        words.append("revoked" if set(ends) == {"revoked"} else "expired")
    if "problem" in state:
        words.append("unreachable")
    text = ", ".join(words)
    if record.get("note"):
        link = f" ([source]({record['note_url']}))" if record.get("note_url") else ""
        text += f"<br>**Note:** {record['note']}{link}"
    return text


def spaced(fingerprint):
    return " ".join(fingerprint[i:i + 4] for i in range(0, len(fingerprint), 4))


def strength(info):
    kind, _, bits = info.get("algorithm", "").partition(" ")
    return info.get("algorithm", "") + (" (weak)" if kind in ("RSA", "DSA") and int(bits) < WEAK_BELOW else "")


def key_cell(record, past, today):
    """The fingerprints for one row: keys on the site now, then older ones."""
    def dated(entry, prefix):
        copies = entry["copies"]
        text = f"{prefix} [{copies[0]['date']}]({copies[0]['link']})"
        if prefix == "old," and copies[-1]["date"] != copies[0]["date"]:
            text += f" to [{copies[-1]['date']}]({copies[-1]['link']})"
        return text if confirmed(copies) else text + " (one copy)"

    domain, keys = record["domain"], record["keys"]
    live = sorted(key for key in keys if "last_seen" not in keys[key])
    old = sorted((set(keys) | set(past)) - set(live))
    dead = sum(ended(keys[key], today) == "revoked" for key in live)
    uses = {keys[key].get("use") for key in live}
    shared = f"{uses.pop()}, " if len(uses) == 1 and any(uses) else ""
    lines = [f"{len(live)} keys, {shared}{f'{dead} revoked, ' if dead else ''}[listed here](sites/{domain}/record.json)"]
    if len(live) <= MAX_SHOWN:
        lines = [f"`{spaced(key)}` " + ", ".join(filter(None, [
            strength(keys[key]), keys[key].get("use"), ended(keys[key], today), dated(past[key], "archived") if key in past else ""])) for key in live]
        lines = [line.rstrip() for line in lines]
    if len(old) > MAX_SHOWN:
        lines.append(f"{len(old)} old keys, [listed here](sites/{domain}/archive.json)")
    else:
        for key in old:
            info = keys.get(key) or past[key]
            mark = "revoked, " if ended(info, today) == "revoked" else ""
            seen = dated(past[key], "old,") if key in past else f"old, last seen {info['last_seen']}"
            lines.append(f"`{spaced(key)}` {mark}{seen}")
    return "<br>".join(lines)


def write_readme():
    today = datetime.now(timezone.utc).date().isoformat()
    checked = load(ROOT / "checked.json", {})
    config = tomllib.loads((ROOT / "sites.toml").read_text()) if (ROOT / "sites.toml").exists() else {}
    tables = {category: [] for category in [*config.get("categories", []), OTHER]}
    records = [load(path, None) for path in (ROOT / "sites").glob("*/record.json")]
    for record in sorted(records, key=lambda item: item["name"].lower()):
        domain, state = record["domain"], checked.get(record["domain"], {})
        shown = key_cell(record, load(ROOT / "sites" / domain / "archive.json", {}), today)
        first = min(info["first_seen"] for info in record["keys"].values())
        tables[record.get("category", OTHER)].append(f"| [{record['name']}](https://{domain}) ([key](sites/{domain}/keys.asc)) | {shown} "
                    f"| {status(record, state, today)} | {first} | {state.get('ok', 'never')} |")
    tables = {category: rows for category, rows in tables.items() if rows}
    lines = [" · ".join(f"[{name}](#{re.sub(r'[^a-z0-9 -]', '', name.lower()).replace(' ', '-')}) ({len(rows)})"
                        for name, rows in tables.items())]
    for category, rows in tables.items():
        lines += ["", f"### {category}", "", "| Site | Keys | Status | First seen | Last checked |",
                  "|---|---|---|---|---|", *rows]
    path = ROOT / "README.md"
    before, _, rest = path.read_text().partition("<!-- table -->\n")
    _, _, after = rest.partition("<!-- /table -->\n")
    path.write_text(before + "<!-- table -->\n" + "\n".join(lines) + "\n\n<!-- /table -->\n" + after)


# --- verify -----------------------------------------------------------------

def verify(domain, file, signature):
    """Exit codes: 0 match, 1 no match, 2 unknown, 3 match with a catch."""
    folder = ROOT / "sites" / domain
    if not DOMAIN.fullmatch(domain) or not (folder / "record.json").exists():
        print(f"UNKNOWN: {domain} is not on the list")
        return 2
    for path in filter(None, (file, signature)):
        if not Path(path).is_file():
            raise Problem(f"no such file: {path}")
    record = load(folder / "record.json", None)
    past = load(folder / "archive.json", {})
    keys = {**{key: {**info, "archived": True} for key, info in past.items()}, **record["keys"]}
    if record.get("note"):
        print(f"NOTE: {record['note']} {record.get('note_url', '')}".rstrip())
    with Ring(*known_keys(folder)) as ring:
        text, signers = ring.check(file, signature)
    if not signers:
        print("UNKNOWN: no signature found in that file")
        return 2
    if any(verdict == "BADSIG" for _, verdict in signers):
        print("NO MATCH: the signature is broken, the file was changed after signing")
        return 1

    ours = [(key, verdict) for key, verdict in signers if key in keys]
    clean = [key for key, verdict in ours if verdict == "GOODSIG"
             and "last_seen" not in keys[key] and "archived" not in keys[key]]
    if clean:
        code, key = 0, clean[0]
        print(f"MATCH: signed by a key {domain} publishes")
    else:
        usable = [(key, verdict) for key, verdict in ours if verdict != "REVKEYSIG"]
        if not usable:
            reason = "a key that was revoked" if ours else f"a key {domain} never published here"
            print(f"NO MATCH: signed by {reason}: {signers[0][0]}")
            return 1
        code, (key, verdict) = 3, usable[0]
        catch = {"EXPKEYSIG": "the key has expired", "EXPSIG": "the signature has expired"}.get(verdict)
        if "last_seen" in keys[key]:
            catch = f"the site stopped publishing this key, last seen {keys[key]['last_seen']}"
        if "archived" in keys[key]:
            catch = "an old key, only known from archived copies of the site"
            if not confirmed(past[key]["copies"]):
                catch += ", and from a single one"
        print(f"MATCH, WITH A CATCH: {catch}")
    print(f"key:        {spaced(key)}")
    print(f"type:       {', '.join(filter(None, [strength(keys[key]), keys[key].get('use')]))}")
    if "first_seen" in keys[key]:
        print(f"first seen: {keys[key]['first_seen']}")
    if key in past:
        print(f"archived:   {past[key]['copies'][0]['date']} {past[key]['copies'][0]['link']}")
    if not signature and text:
        shown = "".join(c for c in text.decode(errors="replace") if c.isprintable() or c in "\n\t")
        print("\nOnly this part was signed:\n" + shown)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    fetching = commands.add_parser("update")
    fetching.add_argument("domain", nargs="*")
    fetching.add_argument("--pages", type=Path)
    fetching.add_argument("--message", type=Path)
    check = commands.add_parser("verify")
    check.add_argument("domain")
    check.add_argument("file")
    check.add_argument("signature", nargs="?")
    commands.add_parser("archive").add_argument("links", type=Path)
    commands.add_parser("revoked")
    commands.add_parser("readme")
    args = parser.parse_args()
    try:
        if args.command == "update":
            SAVED_PAGES.update(load(args.pages, {}) if args.pages else {})
            return update(args.domain, args.message)
        if args.command == "verify":
            return verify(args.domain.lower(), args.file, args.signature)
        if args.command == "archive":
            return archive(args.links)
        if args.command == "revoked":
            return check_revoked()
        return write_readme()
    except Problem as problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
