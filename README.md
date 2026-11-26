# pwaudit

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
MIT
