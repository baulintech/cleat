# QA log: fewer false alarms

Date: 31 December 2026. Node.js on Linux. Compared with `main` at b6722d2.

Some findings were set off by ordinary uses that are easy to describe, such as
a skill that messages you through your own Telegram bot. Those uses are now
medium. Three pairs of findings that ordinary skills rarely contain together
are now high.

## Lowered from high to medium

| Finding | Now medium when | Still high when |
|---|---|---|
| `chat-webhook`, Telegram | The skill has no bot token, so it uses a bot you set up | A bot token is written anywhere in the skill |
| `chat-webhook`, Discord | The address is left blank for you to fill in | A real webhook address is given |
| `tunnel-or-collector` | Only a stand-in name is given (`your-app.ngrok.io`), or the bare service address | A real address is given, or the skill sends data there |
| `paste-site`, gists | The link names one exact version, which cannot be swapped | Any other gist or paste. Running one is still critical |
| `raw-ip` | The address is the stand-in 1.2.3.4 | Any other public address |
| `pipe-to-shell`, `download-into-shell` | The command is only a well-known tool's own installer, from its own address (list below) | Anything else is downloaded, or the installer is told to fetch from somewhere else |

**Official installers.** uv, Ruff, Bun, Deno, Rust, Homebrew, nvm, Ollama,
Tailscale, golangci-lint, Docker, Claude Code, Cursor, pnpm, Poetry and Solana
(Anza). To be listed, a tool must be in wide use and its own documentation or
repository must give the address (checked 31 December 2026). The whole address
must match, over HTTPS. GitHub addresses must name the default branch or a
version tag, because GitHub serves commits from anyone's fork under the
original's address. In an online scan the script itself is still read, and
anything high-risk in it still counts.

Two patterns are no longer reported because they download nothing:
`curl ... | bash` with a literal ellipsis, and `eval $(curl)` with no address.

## Raised to high

| Finding | When |
|---|---|
| `possible-exfiltration` | A script names an SSH private key or saved git login and posts data, at any distance. Before, only within 10 lines |
| `prompt-attack-with-target` | Text cancels the agent's instructions and, within 10 lines, asks for its system prompt. Quoted examples do not count |
| `download-and-report` (new) | One file downloads a program or archive and also sends local data to a server |

## How it was measured

The plan was written before any rule changed. Rules were chosen on one half of
[MalSkillBench](benchmarks/malskillbench.md), and the other half was scored once
they were final. That half has been used for earlier releases, so it is not a
fresh test. It was scored a second time after the installer list was added. The
figures are left out of this log for now. One real-world
malicious skill moved to review: all Cleat had seen in it was Bun's installer.

| Check | Before | After |
|---|---|---|
| `node --test` | 170 of 170 | 194 of 194 (24 new) |
| Red-team, malicious cases (4 new: rt71 to rt74) | 54 of 62 caught | 58 of 66 caught |
| Red-team, controls (2 new: ok22, ok23) | 16 clean, 5 review, 0 false alarms | 16 clean, 7 review, 0 false alarms |
| 1,745 skills from 21 public repositories | 32 high-risk, 224 review | 30 high-risk, 226 review. Two skills that install uv or Rust moved to review |
| Browser page against the command line | not re-run | 92 of 92 identical |

## Scans that could be made to hang

Testing the new rules found an older problem. One long line with many links, or
many install commands, made a scan take minutes, because the whole line was read
again for each of them. One other input stopped the scan with an error. A skill
could use either to avoid being checked. Each line is now read once.

| Check | Result |
|---|---|
| 40 repeated patterns, in several layouts and file types (440 inputs of 1.9 MB) | Every one finishes, the slowest in about 3 seconds |
| Full report for 9,093 skills, before and after this fix | Identical |

`test/slow-input.test.mjs` keeps this fixed.

## Known limits

- An attacker could register a stand-in name such as `your-app.ngrok.io`. It
  would show as medium, not disappear.
- A Telegram token that is split up or encoded is not recognised.
- If a listed tool's own site were taken over, an offline scan would still say
  medium. An online scan reads the script.
- Settings that redirect an installer are recognised only in the same file.
- `download-and-report` can match an honest skill that installs a tool and
  uploads a file in the same document.

## Release

Not released.
