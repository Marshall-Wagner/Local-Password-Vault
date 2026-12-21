"""Codes from the Windows (Python) TOTP module, for the Android parity test (TotpTest).

    python tools/make_totp_fixture.py   ->  android/app/src/test/resources/fixtures/totp_cases.json
"""

import base64
import json
import random
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))
from pwvault import totp  # noqa: E402

rnd = random.Random(7)
cases = []
for i in range(60):
    secret = bytes(rnd.randrange(256) for _ in range(rnd.choice([10, 16, 20, 32, 64])))
    key = base64.b32encode(secret).decode().rstrip("=")
    kind = i % 6
    if kind == 0:
        text = key
    elif kind == 1:
        text = " ".join(key[j:j + 4] for j in range(0, len(key), 4)).lower()
    elif kind == 2:
        algo = rnd.choice(["SHA1", "SHA256", "SHA512"])
        text = f"otpauth://totp/Site:user{i}%40example.com?secret={key}&issuer=Site&algorithm={algo}&digits=" \
               f"{rnd.choice([6, 7, 8])}&period={rnd.choice([15, 30, 60])}"
    elif kind == 3:
        text = f"steam://{key}"
    elif kind == 4:
        text = f"otpauth://totp/x?secret={key}&encoder=steam"
    else:
        text = f"otpauth://totp/Only%20Label?secret={key.lower()}"
    times = [rnd.uniform(0, 4e9) for _ in range(4)] + [59, 1111111109]
    p = totp.parse(text)
    cases.append({"text": text, "issuer": p.issuer, "account": p.account, "digits": p.digits, "period": p.period,
                  "codes": [[t, totp.code_at(p, t), totp.current_code(text, now=t)[1]] for t in times]})

errors = {}
for bad in ["", "hello world 1", "otpauth://hotp/x?secret=JBSWY3DP&counter=1", "otpauth://totp/x?digits=6",
            "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", "JBSWY3D!", "otpauth://totp/x?secret=JBSWY3DP&digits=4",
            "otpauth://other/x?secret=JBSWY3DP"]:
    try:
        totp.parse(bad)
        errors[bad] = None
    except totp.TotpError as exc:
        errors[bad] = str(exc)
strict = {}
for text in ["hello world", "JBSWY3DPEHPK3PXP", "JBSW Y3DP EHPK 3PX"]:
    try:
        totp.check_new(text)
        strict[text] = None
    except totp.TotpError as exc:
        strict[text] = str(exc)

out = PROJECT / "android/app/src/test/resources/fixtures/totp_cases.json"
out.write_text(json.dumps({"cases": cases, "errors": errors, "strict": strict}, indent=1), encoding="utf-8")
print("wrote", out, len(cases), "cases")
