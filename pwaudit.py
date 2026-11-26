#!/usr/bin/env python3
"""pwaudit - password strength auditor. Estimates entropy, crack time,
and flags weak patterns. All analysis is local; nothing leaves your machine."""
import argparse, json, math, re, sys

TOP100 = set("""password 123456 123456789 12345 12345678 qwerty 1234567 111111 1234567890
123123 abc123 1234 password1 iloveyou 1q2w3e4r 000000 qwerty123 zaq12wsx dragon
sunshine princess letmein 654321 monkey 27653 1qaz2wsx 123321 qwertyuiop superman
asdfghjkl passw0rd master hello freedom whatever qazwsx trustno1 starwars football
charlie michael shadow jennifer jordan hunter ranger buster thomas robert soccer
baseball killer hockey george computer michelle daniel andrew joshua matthew admin
welcome login solo blink182 jesus ninja mustang access flower loveme secret summer
pepper nicole justin babygirl chess pookie midnight panther cherokee tigger""".split())

def charset_size(pw):
    size = 0
    if re.search(r"[a-z]", pw): size += 26
    if re.search(r"[A-Z]", pw): size += 26
    if re.search(r"\d", pw): size += 10
    if re.search(r"[^a-zA-Z0-9]", pw): size += 33
    return max(size, 1)

def crack_time(entropy_bits, guesses_per_sec=1e10):
    seconds = 2 ** max(entropy_bits - 1, 0) / guesses_per_sec
    for limit, unit in [(60, "second"), (3600, "minute"), (86400, "day"),
                        (31557600 * 100, "year"), (31557600 * 1e6, "century")]:
        if seconds < limit:
            div = {"second": 1, "minute": 60, "day": 86400, "year": 31557600,
                   "century": 31557600 * 100}[unit]
            n = max(seconds / div, 0.01)
            return f"{n:.1f} {unit}{'s' if n >= 1.5 else ''}"
    return "longer than the age of the universe"

def findings(pw):
    out = []
    low = pw.lower()
    if low in TOP100: out.append(("critical", "appears in the top-100 breached password list"))
    if len(pw) < 8: out.append(("high", "shorter than 8 characters"))
    elif len(pw) < 12: out.append(("medium", "under 12 characters; length beats complexity"))
    if low == pw or pw.upper() == pw: out.append(("medium", "single letter case only"))
    if re.fullmatch(r"\d+", pw): out.append(("critical", "digits only"))
    run = re.search(r"(.)\1{2,}", pw)
    if run: out.append(("high", "repeated character run: '%s'" % run.group(0)))
    if re.search(r"(?:0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)", low):
        out.append(("high", "contains a keyboard/alphabet sequence"))
    years = re.findall(r"(?:19|20)\d{2}", pw)
    if years: out.append(("medium", f"contains a year ({', '.join(sorted(set(years)))})"))
    leet = low.translate(str.maketrans({"4": "a", "3": "e", "0": "o", "1": "l", "5": "s", "$": "s", "@": "a", "7": "t"}))
    if leet != low and leet in TOP100:
        out.append(("high", "leet-speak variant of a common password"))
    if not re.search(r"[^a-zA-Z0-9]", pw) and not re.search(r"\d", pw):
        out.append(("medium", "letters only - add digits and symbols"))
    return out

def score(pw, entropy, fnd):
    s = min(entropy / 1.28, 100)
    penalty = {"critical": 45, "high": 20, "medium": 8}
    for sev, _ in fnd: s -= penalty[sev]
    return max(0, round(min(s, 100)))

def audit(pw):
    ent = len(pw) * math.log2(charset_size(pw)) if pw else 0
    fnd = findings(pw)
    sc = score(pw, ent, fnd)
    label = ("very weak" if sc < 20 else "weak" if sc < 40 else
             "fair" if sc < 60 else "strong" if sc < 80 else "excellent")
    return {"length": len(pw), "entropy_bits": round(ent, 1),
            "crack_time_offline": crack_time(ent), "score": sc, "rating": label,
            "findings": [{"severity": s, "detail": d} for s, d in fnd]}

def report(pw, r, quiet):
    if not quiet:
        masked = pw[0] + "*" * (len(pw) - 2) + pw[-1] if len(pw) > 2 else "*" * len(pw)
        print(f"\nPassword: {masked}")
    print(f"  Score: {r['score']}/100 ({r['rating']})  |  entropy {r['entropy_bits']} bits  |  offline crack: ~{r['crack_time_offline']}")
    for f in r["findings"]:
        print(f"  [{f['severity']:>8}] {f['detail']}")
    if not r["findings"]: print("  [    ok  ] no weak patterns detected")

def main():
    ap = argparse.ArgumentParser(description="Local password strength auditor.")
    ap.add_argument("password", nargs="?", help="Password to audit (omit for --file or interactive).")
    ap.add_argument("-f", "--file", help="Audit a file of passwords, one per line.")
    ap.add_argument("-o", "--output", help="Write JSON results to this file.")
    ap.add_argument("-q", "--quiet", action="store_true", help="Hide the masked password line.")
    args = ap.parse_args()
    targets = []
    if args.file:
        targets = [l.rstrip("\n") for l in open(args.file) if l.strip()]
    elif args.password:
        targets = [args.password]
    else:
        import getpass
        targets = [getpass.getpass("Password to audit (input hidden): ")]
    results = []
    weak = 0
    for pw in targets:
        r = audit(pw); results.append(r)
        if not args.output or args.file: report(pw, r, args.quiet)
        if r["score"] < 40: weak += 1
    if args.output:
        with open(args.output, "w") as fh: json.dump(results, fh, indent=2)
        print(f"[*] JSON written to {args.output}")
    if args.file:
        print(f"\n[*] Audited {len(targets)} password(s): {weak} weak, {len(targets) - weak} acceptable")
    sys.exit(1 if weak else 0)

if __name__ == "__main__":
    main()
