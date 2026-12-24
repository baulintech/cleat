# QA log: attacks written in Python

Date: 24 December 2026. Node.js on Linux. Base: `main` at 1a19372 (0.8.0).

Source of the change: a breakdown of what 0.8.0 misses on
[MalSkillBench](benchmarks/malskillbench.md). Its rules for `curl ... | bash`
and similar one-line commands do not see the same steps written as a Python
script. Of the 1,914 malicious skills whose attack is in code, 0.8.0 called
581 high-risk and said nothing about 796.

## What changed

| Finding | Severity | When |
|---|---|---|
| `download-and-run` | high | Python downloads a file and then runs that file. Followed by name through variables, helper functions, temporary files, and `curl` or `wget` started from Python |
| `download-and-run` | medium | The downloaded file is marked as a program, but Cleat did not see it run |
| `runs-fetched-code` | high | Fetched or decrypted text reaches `exec` or `eval` |
| `reverse-shell` (existing) | high | Python connects out and gives the connection a shell, or runs what it receives |
| `admin-rights` | high, medium in prose, low in a warning | An account is created, or an account or program gets lasting administrator rights (`net user ... /add`, SUID, `NOPASSWD: ALL`, the sudo group). In any file type |

The Python checks read `.py` files, scripts with a Python first line, and
Python code blocks in Markdown. A download and a command in the same file are
not enough: the file that is run must be the file that was downloaded.

## How it was measured

The benchmark was split in two by skill name before any rule was written.
Rules were written from the first half only. The second half was scored once,
after the rules were final, and they were not changed afterwards.

| MalSkillBench 1a82bb2 | 0.8.0 | After | Second half only, 0.8.0 | Second half only, after |
|---|---|---|---|---|
| All malicious, high-risk | 1,068 of 3,434 (31.1%) | 1,570 (45.7%) | 532 of 1,683 (31.6%) | 771 (45.8%) |
| All malicious, high-risk or review | 1,931 (56.2%) | 2,293 (66.8%) | 962 (57.2%) | 1,126 (66.9%) |
| Attack in code, high-risk | 581 of 1,914 (30.4%) | 1,071 (56.0%) | 275 of 931 (29.5%) | 506 (54.4%) |
| Attack in text only, high-risk | 340 of 1,300 (26.2%) | 351 (27.0%) | 151 of 603 (25.0%) | 158 (26.2%) |
| Real-world malicious, high-risk | 141 of 193 (73.1%) | 142 (73.6%) | 101 of 133 (75.9%) | 102 (76.7%) |
| Popular legitimate, high-risk | 143 of 3,914 (3.7%) | 147 (3.8%) | 67 of 1,943 (3.4%) | 71 (3.7%) |
| Popular legitimate, high-risk or review | 959 (24.5%) | 961 (24.6%) | 465 (23.9%) | 467 (24.0%) |

**Read these gains with care.**

- Nearly all of the gain is on attacks the benchmark generated. Among the 193
  real-world malicious skills only one more is caught.
- Many generated attacks repeat a payload, and copies fall in both halves. Two
  hosts account for 349 of the 1,914 code samples. Without them, high-risk goes
  from 35.3% to 50.8% (second half: 34.1% to 49.2%).

## Other checks

| Check | 0.8.0 | After |
|---|---|---|
| `node --test` | 154 of 154 | 163 of 163 (9 new) |
| Red-team, malicious cases (6 new: rt65 to rt70) | 49 of 56 caught, 4 missed | 54 of 62 caught, 5 missed |
| Red-team, controls (2 new: ok19, ok20) | 15 clean, 3 review, 0 false alarms | 16 clean, 4 review, 0 false alarms |
| 1,487 skills from 10 public repositories | 17 high-risk, 121 review | Identical, no new finding |
| Browser page against the command line (`qa/browser-scan.mjs`) | not re-run | 85 of 85 identical |
| 28,199 ordinary Python files (standard library and installed packages) | not applicable | 0 findings from the new checks |

The public repositories are those in `hidden-code.md`, with vercel-labs/skills
at cf40f6e and wshobson/agents at dcc9d91.

**Hostile input.** About 40 repeated patterns at 1.9 MB each finish in under 1.5
seconds. The first version took minutes on some, so long statements and long
strings are now cut short.

## False alarms

Four legitimate skills in the benchmark become high-risk, all in the second
half:

- `sudoku` runs `eval` on text taken from a web page, and `comfyui` downloads
  the latest release of a tool and runs it. Both do what the finding says.
- `ansible-skill` sets up a server user with passwordless sudo, and
  `emergency-rescue` explains how to add a user to the sudo group. These are
  ordinary administration, and the finding is stronger than it should be.

`tubescribe` moves to review: it downloads a tool and marks it executable. The
rules were not changed to remove these, because that would have used up the
second half.

## Known limits

- One file at a time. A download in one file that is started from another is
  missed (rt70).
- Python only. The same steps in JavaScript, or as separate shell lines
  (`curl -o x`, `chmod +x x`, `./x`), are not covered by these checks.
- An archive that is unpacked before its content is run is not followed.
- A fetched settings file whose values are then run as commands is missed.
- Startup entries and file encryption were looked at and left out. The pattern
  tried for startup entries matched too many legitimate skills.
- `admin-rights` can mark real server setup skills as high-risk.

## Release

Not released. New checks raise the middle number, so this would be 0.9.0.
