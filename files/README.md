# Password Strength & Similarity Checker (DSA Project, C)

Checks how strong a password is, finds weak patterns and repeated strings, and measures how similar a new password is to earlier ones. **No real password storage**: nothing is written to disk, and the session history holds only hashed trigram fingerprints in RAM, wiped on exit.

## Build and run

```bash
gcc -O2 -Wall -Wextra -o pwcheck pwcheck.c -lm
./pwcheck            # interactive menu (password input is hidden)
./pwcheck --demo     # sample run
```
Works on Linux/macOS (termios) and Windows (conio, MinGW/MSVC).

## Data structures and algorithms

| Feature | Technique | Complexity |
|---|---|---|
| Common-password lookup | Hash table with chaining (djb2) | O(1) average |
| Dictionary words hidden inside a password | Rabin-Karp rolling hash | O(n + m) per word |
| Longest repeated substring (e.g. `ab12ab12`) | Rabin-Karp + open-addressing hash table + binary search on length | O(n log n) |
| Keyboard patterns (`qwerty`, `asdf`, `4321`) | KMP search against keyboard rows (forward and reversed) | O(n) per window |
| Whole password is a repeated block (`abcabcabc`) | KMP failure function, smallest period | O(n) |
| Sequences (`abc`, `1234`) and repeated chars (`aaaa`) | Linear scan of runs | O(n) |
| Leet-speak (`P@ssw0rd`) | Character normalization before matching | O(n) |
| Similarity to earlier passwords | FNV-1a hashed 3-grams, sorted arrays, Jaccard via merge | O(n log n) |
| Direct comparison of two passwords | Longest common substring (dynamic programming) | O(n·m) |

Binary search works for repeats because if a substring of length L occurs twice without overlapping, its length L-1 prefix does too.

## Scoring

`base = min(100, entropy_bits / 72 * 100)`, where entropy = length x log2(character pool). Penalties are then subtracted:

| Finding | Penalty |
|---|---|
| Length under 8 / under 12 | 20 / 5 |
| Fewer than 3 character types | 10 |
| Exact match in common-password table | 60 (score capped at 10) |
| Embedded common word (max 2) | 15 each |
| Keyboard pattern | 15 |
| Sequence / repeated character | 10 each |
| Whole password is a repeated block | 25 |
| Repeated substring | 5 + 2L (max 20) |
| Year-like number | 5 |
| Similarity to history 50-79% / 80%+ | 15 / 30 |

Labels: under 30 Very Weak, under 50 Weak, under 70 Fair, under 85 Strong, 85+ Very Strong.

## Privacy design

- Input is not echoed to the terminal.
- No file or network I/O of any kind.
- History stores sorted 32-bit trigram hashes, never the password, and keeps at most 10 entries.
- Buffers are wiped after each analysis and on exit.
- Limitation (be ready to mention in viva): 32-bit trigram hashes are not cryptographic protection. They stand in for "no plain-text storage" in a classroom project. A production system would use salted slow hashes (bcrypt/Argon2) and would not keep history in a CLI session.

## Sample output

```
=== Summer2025! ===
  -15  Contains common word "summer"
  -5   Contains a year-like number (2025)
  -15  Somewhat similar to a password checked earlier (64% overlap)
  [############........] 60/100  FAIR
```

## Ideas to extend

Load a larger wordlist from a file into the hash table; add a Trie for prefix-based dictionary checks; use Aho-Corasick for multi-pattern matching; add a GUI or web front end.
