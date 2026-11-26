<p align="center">
  <img src="assets/banner.png" alt="pwaudit" width="100%">
</p>

# pwaudit

**Local password strength auditor.** Single file, Python 3 standard library only, zero dependencies.

<p>
  <a href="https://001-sec.github.io/pwaudit/"><img alt="site" src="https://img.shields.io/badge/site-001--sec.github.io%2Fpwaudit-ff2d47?style=flat-square"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.8%2B-ff5c70?style=flat-square">
  <img alt="deps" src="https://img.shields.io/badge/dependencies-none-2b2b35?style=flat-square">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-2b2b35?style=flat-square">
</p>

> **Authorized use only.** Audit only passwords you are authorized to assess. Nothing leaves your machine. It is a verification instrument for defenders and learners, in the same category as open-source scanners and audit utilities.

## Quickstart

```bash
curl -O https://raw.githubusercontent.com/001-sec/pwaudit/main/pwaudit.py
python3 pwaudit.py --help
```

Landing page: https://001-sec.github.io/pwaudit/

A local password strength auditor. Estimates entropy and realistic offline crack time, flags weak patterns, and never sends anything over the network.

## Features
- Shannon-style entropy estimate from real charset usage
- Offline crack-time estimate (10 billion guesses/sec attacker)
- Pattern detection: top-100 breached passwords, leet-speak variants, keyboard walks, repeated runs, years, single-case, digit-only
- Interactive mode with hidden input, single password, or batch file audit
- JSON output and exit codes for CI policy checks (non-zero if any password is weak)

## Usage
```
python3 pwaudit.py                      # hidden interactive prompt
python3 pwaudit.py 'SomeP@ssphrase99'   # audit one password
python3 pwaudit.py -f dumpsample.txt -o audit.json
```

## Output
```
  Score: 74/100 (strong)  |  entropy 78.2 bits  |  offline crack: ~9.6 years
  [  medium] contains a year (2024)
```

## Notes
Crack-time assumes an offline attack against a fast hash at 10^10 guesses/sec. Against bcrypt/argon2 with good parameters, real times are far longer; against an online login with rate limiting, they are astronomical. Use it as a relative strength gauge.

## License
MIT, see [LICENSE](LICENSE).

## Contributing

Issues and pull requests are welcome. Keep it dependency-free and single-file.

---

<p align="center">Built by <a href="https://github.com/001-sec">001-sec</a></p>
