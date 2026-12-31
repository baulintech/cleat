# QA log: attacks spread over several steps in shell and JavaScript

Date: 31 December 2026. Node.js on Linux. Compared with the
`feat/fewer-false-alarms` branch at be0b932, which this branch is built on.

Cleat already read `curl ... | bash` on one line, and followed downloads
through Python scripts. The same steps written as separate shell lines, or in
JavaScript, passed.

## What is new

| Finding | Now also covers |
|---|---|
| `pipe-to-shell` | A download edited on its way into a shell: `curl ... \| sed ... \| bash` |
| `download-and-run` | Shell: a file saved on one line and run on a later one, through variables, `mv`, `tee` and wget's own file name. JavaScript and TypeScript: a file saved with `writeFile`, a stream or curl and then started |
| `runs-fetched-code` | Shell: a download held in a variable and passed to `eval` or `bash -c`. JavaScript: fetched text given to `eval`, `new Function`, `vm` or a command |
| `reverse-shell` | JavaScript: a shell joined to a connection, or commands read from one |
| `env-harvest` (high) | JavaScript: every environment variable put in a request. Reading single settings is not flagged |

Scripts are read, and code blocks in Markdown. Nothing is fetched or run.

## When a saved download is medium

- **A repository's releases** on GitHub or GitLab. This is how most command
  line tools are shared.
- **A listed tool's own installer** (see [fewer false alarms](fewer-false-alarms.md)).
- **A readable script, in instructions.** `curl -o install.sh ...` followed by
  `sh install.sh` leaves a file that can be opened first, which a pipe does
  not. It is still high inside a script, where nobody stops between the lines,
  and when the address does not look like a script.

The last one also lets a careful attacker score medium instead of high by
splitting the command in two. The skill still comes out as "review".

## How it was measured

The plan was written before any rule. Rules were chosen on one half of
[MalSkillBench](benchmarks/malskillbench.md), and the other half was scored
once they were final. That half has been used for earlier releases, so it is
not a fresh test. The figures are left out of this log for now.

| Check | Before | After |
|---|---|---|
| `node --test` | 194 of 194 | 207 of 207 (13 new) |
| Red-team, malicious cases (5 new: rt75 to rt79) | 58 of 66 caught | 64 of 71 caught. An older case, rt06, is now caught too |
| Red-team, controls (2 new: ok24, ok25) | 16 clean, 7 review, 0 false alarms | 17 clean, 8 review, 0 false alarms |
| 1,745 skills from 21 public repositories | 30 high-risk, 226 review | No verdict changed. One new medium finding, on a skill already in review |
| Browser page against the command line | 92 of 92 identical | 99 of 99 identical |

## Slow input

The new readers were tried on 900 inputs of 1.9 MB built to slow them down:
repeated brackets, quotes and assignments, 4,000-character gaps, and thousands
of functions. The first version took minutes on several of them. Each now
finishes in under 1.5 seconds.

## What still passes

- A program that one file downloads and another starts.
- An archive that is unpacked first.
- Commands in a Dockerfile, a workflow file or a package.json script.
- JavaScript on lines longer than 5,000 characters, which is packed code. That
  is reported as `long-lines`.
- Values that depend on which branch of the code runs. Cleat reads names, and
  does not work out what a program would do.
