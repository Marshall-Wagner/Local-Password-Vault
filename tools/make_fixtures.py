"""Generate cross-platform fixtures with the real Windows (Python) code for the Android unit tests.

    python tools/make_fixtures.py   ->  android/app/src/test/resources/fixtures/

Needs GnuPG (gpg) for the PGP-encrypted Proton Pass sample. Re-running changes the random parts (salts,
generated passwords), so only re-run it when the formats change - then run the Android tests.
"""

import gzip
import io
import json
import math
import random
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(PROJECT / "tests"))

from pwvault import cracktime, entropy, importers  # noqa: E402
from pwvault.generator import GeneratorOptions, generate_password  # noqa: E402
from pwvault.models import CustomField, Entry  # noqa: E402
from pwvault.storage import Vault  # noqa: E402
from test_benchmark_import import HASHCAT_5, HASHCAT_6  # noqa: E402
from test_importers import PROTON_EXPORT, encrypted_zip, proton_zip  # noqa: E402

OUT = PROJECT / "android" / "app" / "src" / "test" / "resources" / "fixtures"
OUT.mkdir(parents=True, exist_ok=True)
MASTER = "correct horse battery staple 42!"
FAST = {"memory_cost": 1024, "iterations": 1, "lanes": 1}


def write_json(name, data):
    (OUT / name).write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


# ---------------------------------------------------------------- vaults made on Windows
for name, kdf in (("python_fast.lpv", FAST), ("python_default.lpv", None)):
    path = OUT / name
    for p in (path, Path(str(path) + ".bak")):
        if p.exists():
            p.unlink()
    vault = Vault.create(path, MASTER, kdf_params=kdf)
    entries = [
        Entry(title="GitHub", username="octocat", email="octocat@example.com", password="S3cret-Pässwörd ✓",
              urls=["https://github.com", "https://gist.github.com"], notes="line1\nline2 \"quoted\"",
              totp="otpauth://totp/x?secret=ABC", folder="Work", custom_fields=[CustomField("PIN", "1234", True)]),
        Entry(title="Note only", item_type="note", notes="secret note 😀"),
    ]
    entries[0].set_password("newer-password")  # creates history
    vault.settings["generator"] = {"length": 30, "symbols": False}
    vault.add_entries(entries)
    if name == "python_fast.lpv":
        write_json("python_fast_expected.json", {
            "master": MASTER,
            "entries": [e.to_dict() for e in vault.entries],
            "settings": vault.settings,
        })
    Path(str(path) + ".bak").unlink(missing_ok=True)
print("vaults ok")

# ---------------------------------------------------------------- entropy parity cases
random.seed(1234)
passwords = ["", "a", "password", "P@ssw0rd2024!", "qwerty123", "abcabcabc", "aaaaaaaaaaaaaaa", "Summer2019",
             "correcthorsebatterystaple", "Tr0ub4dor&3", "john.smith1985", "xK9#mQ2$vL7!pR4w", "iloveyou",
             "zxcvbnm1234", "Correct-Horse-Battery-42", "1qaz2wsx", "abcdefghijk", "ZYXWV987", "2468aceg",
             "!@#$%^&*", "QWERTYuiop", "Github2024!", "buhtig99", "G1thub-rocks", "Smith1988!", "dr4g0n",
             "abab1212abab", "MonkeyMonkey", "pässwörd123", "密码password", "Ünïcödé-パスワード-x9",
             "😀😀😀secret", "      ", "Velvet-Orbit-Mango-77", "letmein!!!", "1234567890", "9876543210",
             "asdfghjkl;", "1q2w3e4r5t", "Passw0rd!Passw0rd!", "ilovemydog2003", "SuperMan1", "batman1939x"]
passwords += [generate_password(GeneratorOptions(length=random.choice([15, 20, 32, 64]))) for _ in range(25)]
passwords += ["".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(4, 20)))
              for _ in range(15)]
inputs_for = {"Github2024!": ["github", "github.com"], "buhtig99": ["github"], "G1thub-rocks": ["github"],
              "Smith1988!": list(entropy.user_inputs_for(title="smith88")), "john.smith1985": ["john", "smith"]}
cases = []
for pw in passwords:
    inputs = inputs_for.get(pw, [])
    r = entropy.analyze_password_uncached(pw, inputs)
    cases.append({
        "password": pw, "inputs": inputs, "length": r.length, "pool": r.pool_size,
        "classes": list(r.char_classes), "naive": r.naive_bits, "effective": r.effective_bits,
        "score": r.score, "rating": r.rating, "offline": r.crack_time_offline, "online": r.crack_time_online,
        "patterns": [[p.start, p.end, p.kind, p.token, p.bits, p.detail] for p in r.patterns],
        "warnings": list(r.warnings), "suggestions": list(r.suggestions),
    })
user_inputs = [
    {"args": ["GitHub", "octocat", "me@example.com", ["https://www.github.com/login"]],
     "result": list(entropy.user_inputs_for("GitHub", "octocat", "me@example.com", ["https://www.github.com/login"]))},
    {"args": ["https://www.github.com/login smith88", "", "", []],
     "result": list(entropy.user_inputs_for(title="https://www.github.com/login smith88"))},
    {"args": ["My Bank", "jsmith_77", "", ["bank.example.co.uk:8443/path", "androidapp://com.bank.app"]],
     "result": list(entropy.user_inputs_for("My Bank", "jsmith_77", "", ["bank.example.co.uk:8443/path", "androidapp://com.bank.app"]))},
]
durations = [math.log10(s) for s in (0.4, 1, 59.4, 59.6, 3599, 7200, 86000, 86400 * 3, 86400 * 364.9, 86400 * 400)]
durations += [math.log10(y * cracktime.SECONDS_PER_YEAR) for y in (5000, 3.4e6, 2.5e13, 1.3e17, 4e106)]
write_json("entropy_cases.json", {
    "cases": cases,
    "user_inputs": user_inputs,
    "human_duration": [[s, entropy.human_duration(s)] for s in (0.5, 59, 61, 3600 * 5, 86400 * 40, 3.2e7 * 2.5, 3.2e9, 3.2e11, 3.2e14, 3.2e17, 3.2e20, 1e300)],
})

# ---------------------------------------------------------------- crack time parity
write_json("cracktime_cases.json", {
    "rates": {h.key: {s.key: cracktime.guesses_per_second(h.key, s.key) for s in cracktime.SCHEMES} for h in cracktime.HARDWARE},
    "sources": {h.key: {s.key: h.rate_source(s.key) for s in cracktime.SCHEMES} for h in cracktime.HARDWARE},
    "labels": [[h.key, h.label, h.detail, h.group] for h in cracktime.HARDWARE],
    "durations": [[d, cracktime.format_duration(d)] for d in durations],
    "scientific": [[v, cracktime.scientific(v)] for v in (46.9, math.log10(9.96e5), 21.75, 3.0, 106.6)],
    "rates_text": [[r, cracktime.format_rate(r)] for r in (29.5e9, 5750, 84.4, 1.74e12, 999, 2.5e15, 0.5)],
    "estimates": [
        {"password": pw, "hardware": hw, "scheme": sc,
         "average": (e := cracktime.estimate(entropy.analyze_password_uncached(pw).naive_bits,
                                              entropy.analyze_password_uncached(pw).effective_bits, hw, sc)).average,
         "worst": e.worst_case, "smart": e.smart_average, "online": e.online_average}
        for pw in ("password1", "Summer2019!", "K7#pSs-w0rD!q2Zx") for hw in ("home", "rig", "rtx3090")
        for sc in ("md5", "bcrypt", "argon2id")],
    "bandwidth": [[n, cracktime.bandwidth_for_device(n)] for n in (
        "NVIDIA GeForce RTX 3080", "NVIDIA GeForce RTX 3080 Ti", "My PC (NVIDIA GeForce RTX 4080 SUPER)", "Some GPU", "")],
    "argon2_bytes": cracktime.ARGON2_BYTES_PER_GUESS,
})
(OUT / "hashcat6.txt").write_text(HASHCAT_6, encoding="utf-8")
(OUT / "hashcat5.txt").write_text(HASHCAT_5, encoding="utf-8")
write_json("hashcat_parsed.json", {name: {"device": (r := cracktime.parse_hashcat_benchmark(text)).device,
                                          "rates": r.rates, "notes": list(r.notes)}
                                   for name, text in (("hashcat6", HASHCAT_6), ("hashcat5", HASHCAT_5))})

# ---------------------------------------------------------------- importer inputs + expected output
files = {}
files["proton_export.zip"] = proton_zip(extra={"Proton Pass/files/notes.json": json.dumps({"vaults": {}})})
files["data.json"] = json.dumps(PROTON_EXPORT).encode()
files["data.json.gz"] = gzip.compress(json.dumps(PROTON_EXPORT).encode())
nested = io.BytesIO()
with zipfile.ZipFile(nested, "w") as zf:
    zf.writestr("inner/Proton Pass_export.zip", proton_zip())
    zf.writestr("readme.md", "ignored")
files["nested.zip"] = nested.getvalue()
csv_bytes = b"name,url,username,password\nA,https://a.com,u,p\n"
tar_buf = io.BytesIO()
with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
    info = tarfile.TarInfo("exports/chrome.csv")
    info.size = len(csv_bytes)
    tf.addfile(info, io.BytesIO(csv_bytes))
files["backup.tar.gz"] = tar_buf.getvalue()
files["protected.zip"] = encrypted_zip("logins.csv", b"name,url,username,password\nZ,https://z.com,u,zip-pw\n",
                                       b"zip secret")
files["bitwarden.json"] = json.dumps({"encrypted": False, "folders": [{"id": "f1", "name": "Banking"}], "items": [
    {"type": 1, "name": "Bank", "folderId": "f1", "notes": None,
     "login": {"username": "u", "password": "p", "totp": None, "uris": [{"uri": "https://bank.com"}]},
     "fields": [{"name": "PIN", "value": "1234", "type": 1}]}]}).encode()
files["proton.csv"] = (
    'type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\r\n'
    'login,Shop,"https://a.com, https://b.com","[{""url"":""https://c.com"",""mode"":1}]",me@x.com,," spaced pw ",'
    '"multi\nline",,1700000000,1700000100,Personal\r\n'
    'creditCard,Card,,,,,,"{""note"": ""my card"", ""cardholderName"": ""Jane"", ""number"": ""4111"", ""pin"": ""1""}",'
    ',1700000000,1700000000,Personal\r\n').encode()
files["semicolon.csv"] = b"Title;Username;Password;URL\nBank;me;p;bank.com\n"
files["bad.csv"] = b"a,b,c\n1,2,3\n"
# PGP-encrypted Proton export (passphrase "export passphrase"), made with GnuPG like Proton's.
with tempfile.TemporaryDirectory() as tmp:
    plain = Path(tmp) / "plain.json"
    plain.write_text(json.dumps(PROTON_EXPORT))
    armored = Path(tmp) / "data.pgp"
    subprocess.run([importers.find_gpg(), "--batch", "--yes", "--quiet", "--no-symkey-cache", "--pinentry-mode",
                    "loopback", "--passphrase-fd", "0", "--symmetric", "--armor", "--cipher-algo", "AES256",
                    "--output", str(armored), str(plain)], input=b"export passphrase\n", check=True, capture_output=True)
    files["proton_pgp.zip"] = proton_zip("data.pgp", armored.read_bytes())

from test_importers import BITWARDEN_EXPORT, bitwarden_protected_export  # noqa: E402

files["bitwarden_protected_pbkdf2.json"] = json.dumps(bitwarden_protected_export(BITWARDEN_EXPORT, "bw export pass", "pbkdf2")).encode()
files["bitwarden_protected_argon2.json"] = json.dumps(bitwarden_protected_export(BITWARDEN_EXPORT, "bw export pass", "argon2")).encode()
files["bitwarden_account.json"] = json.dumps({"encrypted": True, "encKeyValidation_DO_NOT_EDIT": "2.a|b|c", "folders": [],
                                              "items": [{"type": 1, "name": "2.x|y|z"}]}).encode()
files["own_export.json"] = json.dumps({"format": "LocalPasswordVault-export", "version": 1, "entries": [
    {"title": "From Windows", "password": "x", "id": "same-id", "item_type": "login",
     "custom_fields": [{"name": "a", "value": "b", "hidden": True}]}]}).encode()
secrets = {"protected.zip": "zip secret", "proton_pgp.zip": "export passphrase",
           "bitwarden_protected_pbkdf2.json": "bw export pass", "bitwarden_protected_argon2.json": "bw export pass"}
expected = {}
for name, data in files.items():
    (OUT / name).write_bytes(data)
    path = OUT / name
    try:
        result = importers.import_file(path, lambda kind, n, s=secrets.get(name): s)
    except importers.ImportFailed as exc:
        expected[name] = {"error": str(exc)}
        continue
    expected[name] = {
        "entries": [{k: v for k, v in e.to_dict().items() if k not in ("id", "created", "modified")} | {
            "created": e.created if e.source in ("Proton Pass", "Bitwarden") or "csv" in name else None}
            for e in result.entries],
        "warnings": result.warnings, "sources": result.sources, "plaintext_on_disk": result.plaintext_on_disk,
    }
write_json("import_expected.json", expected)
print("fixtures written to", OUT)
for p in sorted(OUT.iterdir()):
    print(f"  {p.name:28} {p.stat().st_size:>8} bytes")
