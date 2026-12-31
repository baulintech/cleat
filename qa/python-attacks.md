# QA log: attacks written in Python

Dates: 24 December 2026, admin rights rule corrected 31 December 2026. Node.js on
Linux. Compared with 0.8.0 (1a19372).

Source of the change: a breakdown of what 0.8.0 misses on
[MalSkillBench](benchmarks/malskillbench.md). Its rules for `curl ... | bash`
and similar one-line commands do not see the same steps written as a Python
script.

## What changed

| Finding | Severity | When |
|---|---|---|
| `download-and-run` | high | Python downloads a file and then runs that file. Followed by name through variables, helper functions, temporary files, and `curl` or `wget` started from Python |
| `download-and-run` | medium | The downloaded file is marked as a program, but Cleat did not see it run |
| `runs-fetched-code` | high | Fetched or decrypted text reaches `exec` or `eval` |
| `reverse-shell` (existing) | high | Python connects out and gives the connection a shell, or runs what it receives |
| `admin-rights` | high, medium in prose, low in a warning | A Windows account is created, or a program is set to run as root for everyone (SUID). In any file type |
| `admin-rights` | medium | Ordinary server setup: a user joins the sudo group, or sudo stops asking for a password (`NOPASSWD: ALL`) |

The Python checks read `.py` files, scripts with a Python first line, and
Python code blocks in Markdown. A download and a command in the same file are
not enough: the file that is run must be the file that was downloaded.

## How it was measured

The benchmark was split in two by skill name before any rule was written.
Rules were written from the first half only, and the second half was scored once
the rules were final. More attacks written in code are now high-risk in both
halves, by a similar amount.

The figures are left out of this log for now.

**Read this gain with care.** Nearly all of it is on attacks the benchmark
generated, and many of those repeat a payload. Catches of real-world malicious
skills barely change.

**The admin rights correction came after that score.** Both legitimate skills
that led to it are in the second half, so results on that half after 31 December
are not an untouched test of this one rule. The other rules did not change.

## Other checks

| Check | 0.8.0 | After |
|---|---|---|
| `node --test` | 154 of 154 | 170 of 170 (9 new here, 7 from `main`) |
| Red-team, malicious cases (6 new: rt65 to rt70) | 49 of 56 caught, 4 missed | 54 of 62 caught, 5 missed |
| Red-team, controls (3 new: ok19 to ok21) | 15 clean, 3 review, 0 false alarms | 16 clean, 5 review, 0 false alarms |
| 1,487 skills from 10 public repositories | 17 high-risk, 121 review | Identical, no new finding |
| Browser page against the command line (`qa/browser-scan.mjs`) | not re-run | 86 of 86 identical |
| 28,199 ordinary Python files (standard library and installed packages) | not applicable | 0 findings from the new checks |

The public repositories are those in `hidden-code.md`, with vercel-labs/skills
at cf40f6e and wshobson/agents at dcc9d91.

**Hostile input.** About 40 repeated patterns at 1.9 MB each finish in under 1.5
seconds. The first version took minutes on some, so long statements and long
strings are now cut short.

## False alarms

Two legitimate skills in the benchmark become high-risk, and both do what the
finding says: `sudoku` runs `eval` on text taken from a web page, and `comfyui`
downloads the latest release of a tool and runs it. `tubescribe` moves to
review: it downloads a tool and marks it executable.

**Corrected on 31 December.** `ansible-skill` sets up a server user with
passwordless sudo, and `emergency-rescue` explains how to add a user to the sudo
group. The first version called both high-risk for ordinary administration. Those
two forms are now medium, so both skills are back at review, as in 0.8.0. Two
malicious samples also moved down from high-risk to review.

## Known limits

- One file at a time. A download in one file that is started from another is
  missed (rt70).
- Python only. The same steps in JavaScript, or as separate shell lines
  (`curl -o x`, `chmod +x x`, `./x`), are not covered by these checks.
- An archive that is unpacked before its content is run is not followed.
- A fetched settings file whose values are then run as commands is missed.
- Startup entries and file encryption were looked at and left out. The pattern
  tried for startup entries matched too many legitimate skills.
- `admin-rights` sends real server setup skills to review, and a malicious skill
  that only adds a sudo user is review too, not high-risk.

## Release

Not released. New checks raise the middle number, so this would be 0.9.0.
