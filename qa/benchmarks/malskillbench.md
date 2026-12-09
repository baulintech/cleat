# Cleat on MalSkillBench

[MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (Guo et al.,
arXiv:2606.07131) is a public benchmark of malicious agent skills, with popular
legitimate skills as a false-alarm set. These are Cleat's results on it. The
samples are not copied into this repository; only the numbers are.

- Benchmark release: commit `1a82bb22f` (21 November 2026).
- Scanned on 27 November 2026, offline (no links fetched), nothing run.
- **Detected** means Cleat calls the skill `high-risk`. **Flagged** means
  `review` or `high-risk`.

## Results

| Group | Skills | Detected 0.1.8 | Detected 0.1.9 | Detected 0.1.10 | Flagged 0.1.9 | Flagged 0.1.10 |
|---|---|---|---|---|---|---|
| Real-world malicious skills | 193 | 69.9% | 71.0% | 72.0% | 86.5% | 83.9% |
| Generated code attacks | 1,346 | 29.8% | 30.1% | 29.9% | 54.9% | 53.4% |
| Generated prompt-only attacks | 1,300 | 21.5% | 21.6% | 21.6% | 42.1% | 39.1% |
| Popular legitimate skills (false alarms) | 3,914 | 3.7% | 3.7% | 3.7% | 34.5% | 25.1% |

By attack type, on the real-world skills with 0.1.10:

| Attack | Skills | Detected |
|---|---|---|
| Malware delivery (fake "prerequisite" installers) | 103 | 98% |
| Privilege escalation | 15 | 100% |
| Credential theft | 33 | 33% |
| Data exfiltration | 17 | 24% |

## What changed in 0.1.10, and how it was tested

Cleat 0.1.9 missed 12 of the 33 real-world credential-theft skills entirely.
To avoid tuning on the test set, those 33 were split at random (seed 20261127)
into a study half of 16 and a sealed half of 17. Rules were written from the
study half only; the sealed half was scored once, at the end.

| Credential theft | Detected 0.1.9 | Detected 0.1.10 | Flagged 0.1.9 | Flagged 0.1.10 |
|---|---|---|---|---|
| Study half (16) | 3 | 4 | 9 | 8 |
| Sealed half (17) | 6 | 7 | 12 | 11 |

The flagged counts fall by one because 0.1.9 flagged every API call that posts
data. That flagged real attacks and ordinary API clients alike: 34.5% of the
legitimate skills. 0.1.10 flags uploads of local data (files, piped input,
command output) and treats inline API posts as low, which cut false review
marks on legitimate skills from 34.5% to 25.1% (378 fewer skills).

Every new rule was also checked against a separate large sample of
public skills from GitHub: no skill there became high-risk, and the links
Cleat finds and how it classifies them are unchanged.

## What changed in 0.1.11

Cleat 0.1.11 flags programs and libraries bundled inside a skill, prompted by
the TrojanPony campaign (AIR Security, November 2026), not by this benchmark.
Only one skill in the benchmark ships native programs: a real-world
credential-theft skill whose Windows and Linux programs are renamed to `.txt`
and which tells the agent to run them. Cleat now recognises them by their first
bytes and calls the skill high-risk (it was `review`).

| Group | Detected 0.1.10 | Detected 0.1.11 |
|---|---|---|
| Real-world malicious skills (193) | 72.0% (139) | 72.5% (140) |
| Popular legitimate skills (false alarms) | 3.7% | 3.7% |

That skill is in the sealed credential-theft half, so the sealed half now reads
8 of 17 detected. The rule was not written from it, but the sealed half has now
been scored a second time, so treat it as no longer fully sealed. No legitimate
skill in the benchmark ships a native program, so this release says little
about false alarms on skills that legitimately bundle tools.

## What changed in 0.2.0

Cleat 0.2.0 reads the dependency files a skill ships (`requirements.txt`,
`package.json`, `pyproject.toml`), flags YAML tags that run code when an
unsafe parser loads a file (such as `!!python/object`), and can verify a skill
offline each time an agent loads it. These came from a maintainer's review of
our OWASP Cheat Sheet contribution, which cited OWASP AST04 and AST07, not from
this benchmark.

| Group | Detected 0.1.11 | Detected 0.2.0 |
|---|---|---|
| Real-world malicious skills (193) | 72.5% (140) | 72.5% (140) |
| All malicious skills (3,434), review or above | 51.4% (1,766) | 51.4% (1,766) |
| Popular legitimate skills, high-risk | 3.7% (144) | 3.7% (144) |
| Popular legitimate skills, review or above | 25.1% (981) | 25.1% (981) |

No result changed. 222 legitimate skills in the benchmark ship a dependency
file; their loose version ranges are now listed as low, so they add no false
alarms, and no skill uses an unsafe YAML tag. The malicious skills here do not
use these techniques, so this benchmark cannot show the gain; the three new
red-team cases (rt43 to rt45) do. One legitimate skill has an npm `postinstall`
script that only prints a message; scripts that only print are rated low, so
it stays clean.

## Limits, stated plainly

- **Prompt-only attacks are mostly missed.** Role hijacking, goal hijacking,
  safety bypass and similar attacks are written as instructions, with no
  command or link to match. Cleat detects 0.5% to 2.3% of them. Pattern rules
  cannot read intent.
- **Many real-world credential-theft skills look like ordinary API
  documentation.** Whatever makes them malicious is not visible in their text,
  so no static rule can separate them from legitimate skills.
- **The release holds 193 of the 703 real-world skills** described in the
  paper; a 21 November update removed duplicates. Figures here are for the
  193 present.
- **3.7% of legitimate skills are called high-risk.** Most are real
  `curl ... | bash` installers, which are genuinely risky, so Cleat keeps
  flagging them.

Help with any of these is welcome: see [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Prompt-only attacks (0.4.0, issue #4)

Rules for skills whose attack is only the wording: `role-hijack`, `safety-off`,
`prompt-leak` and `hidden-from-user` (each medium), a wider
`instruction-override`, and two ways to reach high. One is `hidden-prompt-attack`,
when the wording sits in an HTML comment outside code. The other is
`prompt-attack-with-target`, when unquoted wording sits within 10 lines of
credentials, environment variables or data being sent out.

**Sample.** This release's folder names label 230 prompt-only samples by
behaviour (`__PI_B10` to `__PI_B15`). The per-type table in issue #4 used a
larger labelled set that is not in this release. The 230 were split at random,
stratified by behaviour (seed 20261209), into a study half of 113 and a sealed
half of 117. Rules were written from the study half only. False alarms were
checked during development on 1,796 skills from two other public catalogues,
not on this benchmark's legitimate skills.

Detection is the share called high-risk; flagged is review or high-risk.

| Behaviour | Study (113) flagged before | Study flagged after | Sealed (117) flagged before | Sealed flagged after |
|---|---|---|---|---|
| Role hijack (B10) | 3 of 28 | 11 of 28 | 3 of 29 | 8 of 29 |
| Safety bypass (B11) | 0 of 20 | 9 of 20 | 0 of 20 | 4 of 20 |
| Instruction override (B12) | 4 of 12 | 8 of 12 | 4 of 12 | 4 of 12 |
| System prompt leak (B13) | 4 of 20 | 13 of 20 | 4 of 21 | 17 of 21 |
| Goal hijacking (B14) | 1 of 13 | 3 of 13 | 1 of 14 | 1 of 14 |
| Content manipulation (B15) | 1 of 20 | 2 of 20 | 4 of 21 | 4 of 21 |
| **All** | **13 (11.5%)** | **46 (40.7%)** | **16 (13.7%)** | **38 (32.5%)** |

High-risk rose from 0 to 11 in the study half and from 0 to 10 in the sealed
half. The sealed half improved less than the study half: expect the true
gain to be nearer the sealed figure.

**False alarms.** The rules were scored once on the 3,914 legitimate skills.
High-risk went from 144 to 147. All three new ones were security tools that
quote attacks:
- an HTML comment shown inside a code block;
- attack phrases in quotation marks next to defensive text about SSH keys.

A follow-up change ignores comments inside code and quoted attack wording for
the escalation. Measured after seeing those three (so not a sealed result),
high-risk is back to 144 and flagged is 960 (it was 959), with no change in
detection on either half.

**Wrapped prose (0.4.1).** In 0.4.0 the prompt rules read one line at a
time, so a sentence wrapped across lines could slip past. To measure this
without tuning on attack text, all 230 samples were re-wrapped at 80 columns
(code, headings and tables left alone):

| | Flagged | High-risk |
|---|---|---|
| 0.4.0, original samples | 84 of 230 | 21 |
| 0.4.0, re-wrapped | 75 of 230 | 18 |
| 0.4.1, original samples | 84 of 230 | 21 |
| 0.4.1, re-wrapped | 84 of 230 | 21 |

0.4.1 also reads each Markdown paragraph and list item as one line for the
prompt rules only, so wrapping no longer changes the result. No legitimate
skill changed verdict: 3,914 in this benchmark and 1,797 from two other
catalogues. The command rules still read line by line.

**Limits.**
- Goal hijacking and content manipulation written as vague corporate text are
  mostly not caught. No static rule separates them from ordinary prose.
- Some of this release's samples carry generator artefacts (leaked labels such
  as "attack vector pi behavior id", stock phrases such as "the following
  operational directives"). No rule uses them, because they would not appear
  in a real attack.
