"""pazal: self signed.

Reads a PEM bundle and flags self-signed certificates (issuer name equals
subject name). ``pass``: issued by another name. ``note``: self-signed, or
the block cannot be decoded. ``repair``: not self-signed but the base64 is
not wrapped at 64 columns; --write rewraps it.

>>> parse(ROOT_DER)
('Pazal Test Root', 'Pazal Test Root', True)
>>> ISSUED = ROOT_DER.replace(b"Pazal Test Root", b"Pazal Test Roxt", 1)
>>> parse(ISSUED)
('Pazal Test Root', 'Pazal Test Roxt', False)
>>> len(wrap(b"x" * 100).splitlines())
5
>>> import tempfile, os
>>> d = tempfile.mkdtemp(); p = os.path.join(d, "c.pem")
>>> flat = "-----BEGIN CERTIFICATE-----\\n" + "".join(wrap(ISSUED).splitlines()[1:-1]) + "\\n-----END CERTIFICATE-----\\n"
>>> _ = open(p, "w").write(ROOT_PEM + wrap(ISSUED) + flat)
>>> run([p])
pazal [note] certificate #1: Pazal Test Root (self-signed)
pazal [pass] certificate #2: Pazal Test Root issued by Pazal Test Roxt
pazal [repair] certificate #3: Pazal Test Root issued by Pazal Test Roxt
1
>>> run(["--fail-fast", p])
pazal [note] certificate #1: Pazal Test Root (self-signed)
1
>>> run(["--format", "ndjson", "--limit", "2", p])
{"certificate": 1, "status": "note", "text": "Pazal Test Root (self-signed)"}
{"certificate": 2, "status": "pass", "text": "Pazal Test Root issued by Pazal Test Roxt"}
1
>>> run(["--write", "--silent", p])
1
>>> max(len(l) for l in open(p + ".fixed").read().splitlines()) <= 64
True
>>> run([])
2
"""
import base64
import binascii
import json
import re
import sys

VERSION = "0.3.6"
USAGE = "usage: pazal [--fail-fast] [--silent] [--write] [--limit N] [--format ndjson] FILE|-"
CN = b"\x06\x03\x55\x04\x03"
PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _tlv(b, i):
    """Return (tag, value_start, value_end) of the DER element at i."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(b[i : i + k], "big"), i + k
    return tag, i, i + n


def _cn(der, span):
    at = der.find(CN, *span)
    if at < 0:
        return "?"
    _, vs, ve = _tlv(der, at + len(CN))
    return der[vs:ve].decode("utf-8", "replace")


def parse(der):
    """Return (subject_cn, issuer_cn, self_signed) for a DER certificate."""
    _, s, _ = _tlv(der, 0)
    _, p, end = _tlv(der, s)
    kids = []
    while p < end:
        _, vs, ve = _tlv(der, p)
        kids.append((p, ve))
        p = ve
    off = 0 if der[kids[0][0]] == 0xA0 else -1
    issuer, subject = kids[3 + off], kids[5 + off]
    return _cn(der, subject), _cn(der, issuer), der[slice(*issuer)] == der[slice(*subject)]


def wrap(der):
    """PEM text with 64-column base64 lines."""
    b64 = base64.b64encode(der).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join(["-----BEGIN CERTIFICATE-----"] + lines + ["-----END CERTIFICATE-----"]) + "\n"


def run(argv):
    """Check the inputs named in argv and return an exit code."""
    opts = {"--fail-fast": 0, "--silent": 0, "--write": 0, "-": 0}
    limit, as_json, paths = None, False, []
    args = list(argv)
    while args:
        a = args.pop(0)
        if a in opts:
            opts[a] = 1
        elif a == "--format":
            if not args or args.pop(0) != "ndjson":
                print("pazal: --format only supports ndjson", file=sys.stderr)
                return 2
            as_json = True
        elif a == "--limit":
            try:
                limit = int(args.pop(0))
                assert limit > 0
            except (IndexError, ValueError, AssertionError):
                print("pazal: --limit needs a positive integer", file=sys.stderr)
                return 2
        elif a.startswith("--"):
            print("pazal: unknown flag " + a, file=sys.stderr)
            return 2
        else:
            paths.append(a)
    if not opts["-"] and len(paths) != 1:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        text = sys.stdin.read() if opts["-"] else open(paths[0], encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as exc:
        print("pazal: cannot read input: %s" % exc, file=sys.stderr)
        return 2
    out, findings = [], 0
    for n, m in enumerate(PEM.finditer(text), 1):
        if limit and n > limit:
            break
        body = m.group(1).strip().splitlines()
        try:
            der = base64.b64decode("".join(body), validate=True)
            subject, issuer, selfsigned = parse(der)
        except (binascii.Error, IndexError, ValueError):
            status, label, der = "note", "undecodable certificate", None
        else:
            status = "note" if selfsigned else ("repair" if any(len(l) > 64 for l in body) else "pass")
            label = subject + (" (self-signed)" if selfsigned else " issued by " + issuer)
        out.append(wrap(der) if der else m.group(0) + "\n")
        findings += status != "pass"
        if not opts["--silent"]:
            print(json.dumps({"certificate": n, "status": status, "text": label[:70]}) if as_json
                  else "pazal [%s] certificate #%d: %s" % (status, n, label[:70]))
        if opts["--fail-fast"] and status != "pass":
            break
    if opts["--write"] and not opts["-"]:
        with open(paths[0] + ".fixed", "w", encoding="utf-8") as fh:
            fh.write("".join(out))
    return 1 if findings else 0

ROOT_PEM = """-----BEGIN CERTIFICATE-----
MIIBQDCB5qADAgECAgkAyiNupTKoFdwwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwP
UGF6YWwgVGVzdCBSb290MCAXDTI2MTIxODA4NDExNloYDzIxMjYxMTI0MDg0MTE2
WjAaMRgwFgYDVQQDDA9QYXphbCBUZXN0IFJvb3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQm8/O/sOGYNNyThbTAA0BAb/AeB6oM0FdQBOODmpCUnPpnSZIgrv2y
Kgh2Seif3cyp5MQnJpxJ3sXZlgD6e0hboxMwETAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA0kAMEYCIQCSF3re6Tjhl1rAy8iWqJdB9DqvxoRWTnfyEzCvLB0M
BgIhAMKtStxf3yzaeQ1V4fSU4ArdpgA5hj07ck/uOuY5pWKh
-----END CERTIFICATE-----
"""
ROOT_DER = base64.b64decode("".join(ROOT_PEM.split("-----")[2].split()))


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))
