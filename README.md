# Practice 3 — reference implementation

**Lecturer document. Not for distribution to students.**

This is a worked solution to Practice 3, written to produce the figures in
`Practice3_Marking_Guide.pdf`. It is deliberately *not* a model submission: it has no
test suite of its own and no student report, because the point of it is to generate and
re-check the published numbers.

Standard library only. Python 3.11 or later. No installation; run the scripts where they
sit, in any directory.

## Files

| File | What it is |
|---|---|
| `sha256ref.py` | SHA-256 from FIPS 180-4, with the state and the absorbed-length counter exposed, which is what makes the length-extension attack possible |
| `hmacref.py` | HMAC-SHA256 on top of it, plus the naive `H(k ‖ m)` MAC the students break, and both comparison functions |
| `forge.py` | The length-extension attack, with and without a known key length |
| `measure.py` | Avalanche, collision search, preimage search |
| `passwords.py` | Dictionary generation, leaked-database generation, cracking, and the slow-hash calibration |
| `p3.py` | Command-line front end over all of the above |
| `p3_values.py` | **Produces every published figure.** Writes `p3_values.json` |

## Reproducing the tables in the marking guide

```
python3 p3_values.py
```

Takes a few minutes, most of it the 36-bit collision search and the password runs. It
asserts as it goes, so a failure means something is wrong rather than merely slow. It
writes `p3_values.json`, which is what both documents were generated from — so the
handout and the marking guide cannot drift apart from each other or from the code.

Which section produces which table:

| Marking guide section | Comes from |
|---|---|
| A1 padding table | `p3_values.py`, section A1 |
| A2 published hashes | section A2 |
| A3 resumable state | section A3 |
| C1 the challenge, its glue length and forged tag | section C |
| C2 HMAC vectors | section B of the script (RFC 4231 cases 1 and 2, plus one course value) |
| D1 the eight passwords and the three salted rows | section D |
| B1 avalanche mean and histogram | `measure.avalanche`, 2 000 trials, seed 20357 |
| B2 birthday table and fitted slope | `measure.birthday_table` |
| D1 salt factor | `passwords.crack_unsalted` and `crack_salted` |

`p3_values.py` also measures a preimage table and the PBKDF2/scrypt calibrations. Those
were cut from the handout to shorten it, so nothing in the marking guide depends on them;
they are left in because they are the obvious place to start if you want to put either
back.

## Self-checks

Each module runs its own checks when executed directly:

```
python3 sha256ref.py     # nothing printed: it is imported by the others
python3 hmacref.py       # HMAC against three RFC 4231 vectors
python3 forge.py         # the forgery, with and without a known key length
python3 measure.py       # a short avalanche run and two small collision searches
python3 passwords.py     # a small cracking run and the calibrations
```

## The forgery challenge

The key the students are not given is in the marking guide, not here, so that this
bundle can be opened in front of a class without spoiling the exercise. To check a
submission:

```python
import sys; sys.path.insert(0, '.')
import hmacref as H
ext = bytes.fromhex(open('their_extended_message.txt').read().strip())
tag = bytes.fromhex('their forged tag')
print(H.naive_verify(b'<the key from the marking guide>', ext, tag))
```

## What will and will not reproduce on another machine

**Will reproduce exactly.** Every hash, every padding length, the forged tag, the eight
passwords, and the collision pairs — the collision search walks `"0"`, `"1"`, `"2"`, … in
order, so it is deterministic and every student following the handout finds the same
pairs.

**Will not.** Timings, the avalanche histogram, and anything derived from them. These
depend on the machine. What should hold is the shape: a mean near 128, ratios near 1, and
a fitted slope near 0.5.
