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
fresh test. The figures are left out of this log for now. Catches of real-world
malicious skills did not change.

| Check | Before | After |
|---|---|---|
| `node --test` | 170 of 170 | 179 of 179 (9 new) |
| Red-team, malicious cases (3 new: rt71 to rt73) | 54 of 62 caught | 57 of 65 caught |
| Red-team, controls (1 new: ok22) | 16 clean, 5 review, 0 false alarms | 16 clean, 6 review, 0 false alarms |
| 1,745 skills from 21 public repositories | 32 high-risk, 224 review | Same verdict for every skill |
| Browser page against the command line | not re-run | Identical |

Hostile input: 11 repeated patterns at 1.9 MB each finish in under 1.2 seconds.

## Known limits

- An attacker could register a stand-in name such as `your-app.ngrok.io`. It
  would show as medium, not disappear.
- A Telegram token that is split up or encoded is not recognised.
- Official installers piped into a shell (rustup, uv, Homebrew) are still high,
  because whoever controls that address controls the machine.
- `download-and-report` can match an honest skill that installs a tool and
  uploads a file in the same document.

## Release

Not released.
