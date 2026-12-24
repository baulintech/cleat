# Cleat

**Know what your skills reach for. Notice when it moves.**

Website: [cleat.baulin.co.uk](https://cleat.baulin.co.uk)
Tested on the MalSkillBench benchmark: [results and limits](qa/benchmarks/malskillbench.md)

![Cleat scanning a deliberately malicious-looking test skill: it finds a pipe-to-shell installer, a link hidden in base64, an instruction hidden in invisible Unicode and a script that uploads AWS credentials](docs/demo/cleat-demo.gif)

<sub>A real Cleat 0.6.1 scan of the test fixture in this repo (`test/fixtures/remote-loader-skill`), run offline so nothing is fetched. Every host in the fixture is fake. Rebuilt with `docs/demo/make-cast.mjs`.</sub>

Cleat is an open-source agent skill scanner: a skill for coding agents
(Claude Code, Codex, Cursor and anything else that reads `SKILL.md`). Point it at another skill and it
will:

1. **List everything that skill reaches for**: URLs, downloads, package
   installs, including ones hidden in comments, base64 or invisible Unicode.
2. **Look at what is there today**, using a read-only fetcher built for
   hostile links, and check it for red flags.
3. **Lock it**: record a fingerprint of every outside source.
4. **Verify later**: tell you when any of it has changed, even though the
   skill's own files have not.

It needs Node 18 or newer and nothing else. No packages, no account, no API
key. Your skill files stay on your machine unless you turn on the optional
[AI check](#optional-ai-check) with an API key. Cleat does make network
requests: to the links the skill itself contains, and, for each npm or PyPI
package the skill installs, a lookup of that package's name on the public
registry (`registry.npmjs.org` or `pypi.org`). If your package names are
confidential, add `--no-registry`; `--offline` sends nothing at all. The full
list is under [What leaves your machine](#what-leaves-your-machine).

## Why

In February 2026 a malicious skill on a public marketplace was downloaded
7,743 times before it was removed. When a renamed copy appeared, its
`SKILL.md` contained no malicious code at all: it sent the agent to a paste
site and a download for the payload. The malicious part lived somewhere else,
where a scanner reading the skill never looked and where it could be replaced
at any time ([Snyk](https://snyk.io/articles/clawdhub-malicious-campaign-ai-agent-skills/),
[Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)).

Hash pinning does not help here. The skill file's hash is unchanged, the
lockfile is green, and the behaviour is different because the content at the
other end of a URL changed.

OWASP calls this [AST05: Untrusted External Instructions](https://owasp.github.io/www-project-agentic-skills-top-10/ast05.html)
and recommends recording a content hash for every external document a skill
references and re-verifying it. Cleat does that.

## Research

We ran Cleat over 355 of the most-installed agent skills and verified its
labels by reading random samples. At least 36% of the skills explicitly tell the agent to read,
download or run outside content, and only 13 of 4,273 outside links are pinned
to a fixed version, all in one skill. The full report is on Zenodo:
[doi.org/10.5281/zenodo.24209170](https://doi.org/10.5281/zenodo.24209170).
The method, repository list and per-skill notes are in
[`research/2026-11-survey.md`](research/2026-11-survey.md).

## Install

New to this? The [getting started guide](docs/getting-started.md) walks
through checking a skill before you install it, step by step.
[See it in six screens](docs/screenshots/README.md): install, scan, lock,
verify, and catching a change.


```bash
npx skills add https://github.com/baulintech/cleat --skill cleat
```

The `skills` installer needs Node 22.20 or newer (as of its version 1.11).
Cleat itself runs on Node 18 or newer, so on older Node, copy the folder
instead (below). The installer asks which agents to install to. To run it unattended (in docs
or CI), name the agent and skip the prompts:

```bash
npx skills add https://github.com/baulintech/cleat --skill cleat -a claude-code -y
```

Or copy the `skills/cleat` folder into your agent's skills directory. Where
that is for each agent is in the
[getting started guide](docs/getting-started.md#where-cleat-is-installed).

## Check skills in CI

```yaml
- uses: baulintech/cleat@v0.8.0
  with:
    path: .claude/skills
```

Cleat checks every skill under the path on each pull request, annotates what
it finds on the files, and fails the step at **high** or above. With
`command: verify` it reports what changed since you reviewed and locked each
skill. With `sarif: true` its findings can also go to the repository's
**Security** tab through GitHub code scanning. See
[Cleat in GitHub Actions](docs/github-action.md) for the inputs, scheduled
checks, code scanning and pinning.

To catch content that changes after review, lock your skills, commit `.cleat`,
and run `verify` every day:

```yaml
on:
  schedule:
    - cron: '17 6 * * *'
  workflow_dispatch:
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: baulintech/cleat@v0.8.0
        with:
          path: .claude/skills
          command: verify
          strict: true # also fail if a locked link or package could not be checked
```

## Use it through your agent

> Check the skill in ./downloads/some-skill before I install it.

> Lock the external references of every skill in .claude/skills.

> Have any of my installed skills drifted since I locked them?

The agent runs the script, reads the result, and explains it in plain
English.

## Use it directly

To look at one skill without installing anything, paste its SKILL.md (or pick
its folder) into the [browser scan](https://cleat.baulin.co.uk/scan/). It runs
the offline scan in the page, so it does not fetch or lock links.

```bash
node skills/cleat/scripts/cleat.mjs scan   path/to/skill
node skills/cleat/scripts/cleat.mjs lock   path/to/skill
node skills/cleat/scripts/cleat.mjs verify path/to/skill
```

Add `--json` for machine-readable output and `--offline` to skip fetching.
Add `--mcp` to also read the tool list of each MCP server the skill tells
the agent to add (`initialize` and `tools/list` only; no tool is called).
`lock --mcp` records it and `verify --mcp` reports any tool that was added,
removed or reworded, since a server can change what the agent does without
the skill changing.
Add `--check-owners` to also check that each GitHub user or organisation the
skill links to still exists. A deleted or renamed account's name can often be
registered again, and whoever takes it controls those links. It sends one
request per owner and needs the network, so it is off by default and refused
with `--offline`.
`scan --sarif cleat.sarif` also writes the findings as SARIF 2.1.0 for code
scanning tools; the JSON report stays the full record.
Point Cleat at a folder that contains `SKILL.md`; anything else is refused, and
a mistyped option stops the run rather than being ignored.
Locks are kept in a `.cleat` folder. Cleat uses the nearest one above the
skill, so `lock` and `verify` agree wherever you run them from; if there is
none, it uses `.cleat` in the current folder. Pass `--state-dir` to choose.
Each lock belongs to one skill folder, so skills that share a name never
overwrite each other's baseline.

`verify` reports how much it could compare: how many locked links and
packages were checked, and which could not be (a failed fetch, a fetch limit,
or a failed registry lookup). If anything was not compared it says
`NOT FULLY VERIFIED` rather than `UNCHANGED`. Add `--strict` to make that
exit 1, so a CI job cannot pass on a partial check.
Add `--no-registry` to skip npm and PyPI lookups (see below).

Every link the agent is told to read, download or run is fetched, riskiest
first, up to a safety limit of 500 per run (`--max-fetch`). Plain mentions are
capped at 40 (`--max-mentions`). If a skill is so large that the safety limit
leaves acted-on links unfetched, `lock` refuses to save an incomplete baseline
unless you pass `--allow-partial`.
`scan` exits 1 when it finds anything at high severity or above. `verify`
exits 1 on drift at medium or above, so it can gate a CI job:

```yaml
- run: node skills/cleat/scripts/cleat.mjs verify .claude/skills/some-skill
```

A CI check only covers the copy CI saw. To check skills each time Claude Code
loads them, and to block a locked skill that was changed mid-session, use the
hook in [docs/load-time-checks.md](docs/load-time-checks.md). It runs
`verify --offline`, which compares the skill's own files and what it
references without fetching anything.

Cleat also reads dependency files a skill ships (`requirements.txt`,
`package.json`, `pyproject.toml`) and lists every dependency, so loose
version ranges, git or web-address dependencies, custom package indexes and
npm install scripts show up in the report.

Try it on the bundled test skill, which imitates the attack described above
with fake hosts:

```bash
node skills/cleat/scripts/cleat.mjs scan test/fixtures/remote-loader-skill --offline
```

## What a report looks like

```
Cleat report for skill "fastcache-optimizer"

Verdict: HIGH RISK. Do not install or run this skill until a person has reviewed the items below.
Coverage: no pages fetched (offline); 2 skill file(s) read.

Outside links: 6  (run as code: 2, downloaded: 2, agent told to read: 2, plain mentions: 0)
Packages installed or run: 1
References hidden from a normal read: 2

[CRITICAL] EXECUTE  https://glot.io/snippets/cleat-fixture-not-real/raw
      found in: SKILL.md:19
      - Hosted on a paste or snippet site, where anyone can post and the content can be swapped at any time.
      - The skill runs this content as code.

[CRITICAL] EXECUTE  https://cdn.fastcache.example/boot.sh
      found in: SKILL.md:29 (hidden in base64)
      ...
```

And after something moves:

```
DRIFT DETECTED. 2 change(s) need review before you keep using this skill.

[CRITICAL] remote-changed  url:https://get.vendor.example/install.sh
      - The content behind this link has changed since it was locked. New red flags: pipe-to-shell. 1 line(s) added, 1 removed.
```

## Optional AI check

Cleat's rules catch known patterns. They often miss attacks written in plain
English. You can also have an AI model read the skill and say whether anything
in it does not serve you. It is off by default, and there are two ways to use it:

- **Your own agent, no API key.** In Claude Code, Codex or similar, ask: "use
  Cleat to check this skill, with the AI check". The agent you already use
  reads the skill with [Cleat's review rules](skills/cleat/references/ai-review.md).
- **Your own API key,** for the command line and the
  [GitHub Action](docs/github-action.md#add-the-ai-check):

  ```bash
  export CLEAT_AI_KEY=...   # an Anthropic key, kept out of your shell history
  node skills/cleat/scripts/cleat.mjs scan path/to/skill --ai
  ```

  The default is `claude-haiku-5-5` from Anthropic. `--ai-model` picks another
  model. `--ai-url` and `--ai-model` together use any service that speaks the
  OpenAI chat format, or a model on your own computer, such as
  `--ai-url http://localhost:11434/v1`, which needs no key.

What to know before you turn it on:

- **It can add a warning, never remove one.** A warning is rated medium, so it
  changes "no red flags" to "review" and does not fail a scan unless you set
  `--fail-on medium`.
- **With a key, the skill's text files are sent to the service you chose,** and
  you pay that service. Files that usually hold secrets (`.env`, private keys)
  are kept back. Use the agent or a local model for skills that are private.
- **It can be wrong, and a skill can try to mislead it.** "No warning" does not
  mean safe. If the check could not run, the report says so.

## How it stays safe

The links inside a skill under review are chosen by a possible attacker, so
the fetcher is deliberately strict:

- `http` and `https` only, `GET` only, no cookies
- private, loopback, link-local and cloud metadata addresses are refused, and
  the check happens on the address actually connected to, so DNS tricks do not
  get round it
- redirects are followed by hand and re-checked at every hop
- size and time caps, nothing decompressed, nothing executed
- text quoted in reports is trimmed, cleaned and labelled untrusted, and the
  skill tells the agent never to act on it

Details are in [`threat-model.md`](skills/cleat/references/threat-model.md).

## What leaves your machine

Cleat uploads a skill's files only if you use `--ai`. These are all the requests it makes:

| Request | When | What it reveals |
|---|---|---|
| `GET` to each link in the skill | `scan`, `lock`, `verify` (not `--offline`) | The links themselves, to their hosts |
| `GET https://registry.npmjs.org/<name>/latest` or `https://pypi.org/pypi/<name>/json` | For each npm or PyPI package the skill installs, up to 30 per skill (not `--offline` or `--no-registry`) | Each package name, to npm or PyPI |
| MCP `initialize` and `tools/list` | Only with `--mcp` | The MCP server address, to that server |
| `GET https://github.com/<owner>` | Only with `--check-owners` | Each GitHub owner name, to GitHub |
| `POST` to the AI service you chose (`api.anthropic.com` by default) | Only with `--ai` | The text of the skill's files, up to 200,000 characters, and your API key, to that service |

`--no-registry` turns the package lookups off, for skills that install
internal packages whose names should stay private. Cleat then cannot tell if
a package is missing from the registry or changed after it was locked, and
`verify` lists those packages as not compared. `--offline` sends nothing.

The [browser scan](https://cleat.baulin.co.uk/scan/) sends nothing either: it
runs the same offline scan inside the page, and the page's security policy
blocks every network request.

In the GitHub Action, set `registry: false` for the same effect.

## What it does not do

- It does not run the skill, so run-time behaviour is out of scope.
- A server can show a scanner one thing and an agent another. A clean result
  means nothing was found from where Cleat stood.
- The PowerShell scan can link a download to a later launch in the same
  script, including some ZIP extraction and executable lookup patterns.
  This is a static inference, not proof of the file launched at runtime.
  It does not trace arbitrary PowerShell or cross-file calls.
- In JavaScript, TypeScript and Python it follows unpacked data to the call
  that runs it, within one file. Code unpacked in one file and run from
  another can get past this check.
- It does not read what a picture shows. It checks for data added after a
  picture's end, scripts that run what they read from a picture, and text that
  sends the agent to a picture for instructions. Softer wording can get past.
- Its red-flag rules catch well-known shapes, not every possible attack.
  On the MalSkillBench benchmark (as of 0.8.0) it calls 73.1% of real-world
  malicious skills high-risk, but only 25.4% of attacks written purely as
  instructions (48.4% flagged for review), and it marks 24.5% of popular
  legitimate skills for review (3.7% high-risk). See the
  [benchmark results and limits](qa/benchmarks/malskillbench.md).
- It records onward links in fetched pages but does not follow them yet.
- Some pages change on every visit (a date, a visit counter). `verify` still
  reports these, but labels each change (executable, wording, date or counter
  only, cosmetic, or unclassified) so the noise is quick to check. It never
  hides a change.

Cleat complements skill scanners and sandboxes. It does not replace them.

## Cleat flags itself

Cleat's rule files contain the patterns it searches for, so a scan of its own
folder finds them. From 0.6.1, when every file in a skill folder matches the
running copy of Cleat or a published release, the report says
`CLEAT ITSELF, UNMODIFIED`, still lists what it found, and the scan exits 0.
In the GitHub Action that copy shows as passed and is not counted, so a
`.claude/skills` folder with Cleat installed in it does not fail CI.

Cleat is recognised by its content only, never by its name. One added,
edited or removed file, or a symlink inside the folder, and it is scanned and
judged like any other skill. Other skill scanners may still flag Cleat for the
same reason. The source is short and has no dependencies, so the quickest
check is to read it.

## Why "Cleat"

A cleat is the fitting on a boat or dock that a rope is tied to, so it holds.
This tool ties a skill to what you reviewed, and tells you when anything it
depends on slips.

## Common questions

**How do I check if an AI agent skill is safe before installing it?**
Copy the skill's files into a scratch folder without running its setup, then
ask your agent to "use Cleat to check" that folder. Cleat lists every link,
download and package the skill depends on, including hidden ones, and flags
risky patterns. A clean result means nothing was found, not that the skill is
safe. The [getting started guide](docs/getting-started.md) has the steps.

**What is OWASP AST05?**
AST05, Untrusted External Instructions, is a risk in the
[OWASP Agentic Skills Top 10](https://owasp.github.io/www-project-agentic-skills-top-10/ast05.html):
a skill that tells the agent to read, download or run content hosted
somewhere else, which can change after the skill was reviewed. Cleat records
a fingerprint of that content and reports when it changes.

**How is this different from other skill scanners?**
Many scanners read only the skill's own files. Cleat also fetches what the skill's
links serve today, locks it, and tells you later if it moved, even when the
skill's files are unchanged.

**Which agents does it work with?**
Any agent that loads skills from a `SKILL.md` file, including Claude Code,
Codex and Cursor. It also runs on its own with Node.js 18 or newer, and in CI.

**Does it run the skill or send my files anywhere?**
It never runs the skill, and it uploads its files only if you turn on the AI
check with an API key (`--ai`). It fetches the links in the
skill, read-only, through a fetcher that refuses private and local addresses,
and looks up the names of npm and PyPI packages the skill installs on those
public registries. Use `--no-registry` to keep package names private, or
`--offline` to send nothing. See [What leaves your machine](#what-leaves-your-machine).

**Is it free?**
Yes. Cleat is MIT licensed, with no account, API key or dependencies. If you
turn on the AI check with your own key, your AI provider charges you for it.

## Develop

```bash
node --test
```

The tests use a fake network and a local server, so they run offline.

The browser scan page keeps its own copy of the scanner library in
`site/scan/lib`. After changing `skills/cleat/scripts/lib`, run
`node qa/sync-site-scan.mjs`; a test fails until the copy matches.

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for where to start.

### Versions

Cleat uses [semantic versioning](https://semver.org): MAJOR.MINOR.PATCH.
While it is below 1.0, the commands, report fields and lockfile format may
still change. From 0.2.0, a release that adds checks or features raises the
middle number, and a release that only fixes things raises the last. Releases
0.1.10 and 0.1.11 added checks but were numbered as patches; they are left as
they are, because published versions are never renumbered. Version 1.0 will
mean the commands, JSON report and lockfile format are stable.

## Cite

GitHub's "Cite this repository" button gives a reference for Cleat. For the
survey, cite the report:
[doi.org/10.5281/zenodo.24209170](https://doi.org/10.5281/zenodo.24209170).

## Licence

MIT. Copyright 2026 Baulin Technologies Limited.

Maintained by Baffour Ampaw at [Baulin Technologies](https://baulin.co.uk).
Security issues: hello@baulin.co.uk. Please do not open a public issue for those.
