# Cleat in GitHub Actions

Check the agent skills in a repository on every pull request. Cleat finds each
folder with a `SKILL.md`, checks it, adds its findings as annotations on the
files, and writes a summary to the job page.

Cleat only reads. It never runs the skills it checks and never executes
anything it downloads. It has no dependencies and uses the runner's own
Node.js (18 or newer).

## Check skills on every pull request

```yaml
name: skills
on:
  pull_request:
    paths: ['.claude/skills/**']
permissions:
  contents: read
jobs:
  cleat:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: baulintech/cleat@v0.6.1
        with:
          path: .claude/skills
```

The step fails when a skill has anything rated **high** or above. Change that
with `fail-on`.

If Cleat itself is installed under the path (for example
`.claude/skills/cleat`), an unmodified copy is listed as passed and not
counted, because its rule files match its own patterns. It is recognised by
the content of every file, not by its name, so a changed copy is checked like
any other skill.

Pin actions you did not write. For a security check this matters more, not
less: replace `@v0.6.1` with the full commit SHA of that release, so the code
that checks your skills cannot change under you.

## Notice when a reviewed skill changes

`scan` tells you what a skill reaches for today. `verify` tells you what
changed since you reviewed it, including pages and scripts the skill fetches
that changed upstream while the skill itself stayed the same.

1. Review each skill, then lock it on your own machine and commit the lockfile:

   ```bash
   node skills/cleat/scripts/cleat.mjs lock .claude/skills/my-skill
   git add .cleat && git commit -m "Lock reviewed skills"
   ```

2. Verify in CI on a schedule, so upstream changes are caught even when nobody
   touches the repository. Save this as `.github/workflows/cleat-verify.yml`:

   ```yaml
   name: cleat-verify
   on:
     schedule:
       - cron: '17 6 * * *' # every day at 06:17 UTC
     pull_request:
       paths: ['.claude/skills/**', '.cleat/**']
     workflow_dispatch:
   permissions:
     contents: read
   jobs:
     verify:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v4
         - uses: baulintech/cleat@v0.6.1
           with:
             path: .claude/skills
             command: verify
             strict: true
   ```

The step fails at **medium** or above, which includes any edit to a locked
skill's own files. After you review a change, lock again and commit the new
lockfile.

The summary shows how much was compared for each skill. When a locked link or
package could not be checked (a fetch failed, a limit was hit, or a registry
lookup failed), the skill reads **NOT FULLY VERIFIED** instead of
"unchanged since lock", and the items are listed. `strict: true` fails the
step when that happens, so a job cannot pass on a partial check. A site that
is down for a few minutes will then fail a run too; re-run the job, or drop
`strict` if you would rather see those gaps in the summary only.

Pin the action to a commit SHA in place of `@v0.6.0`, as described above.

### What goes into `.cleat`

`lock` writes a lockfile per skill (hashes, links, package versions) and, by
default, a `snapshots/` folder with a copy of the text each link served, up to
256 KB each, so `verify` can show which lines changed. Committing `.cleat`
commits those copies too. They are copies of public pages the skill links to,
but check that you are happy to keep them in your repository, and expect the
folder to grow with the number of links. Lock with `--no-snapshots` to keep
only the fingerprints; `verify` then still detects every change but cannot
show the changed lines.

## If you already pin your skills

If your repository already pins and reviews its skills, Cleat checks your
pinning in CI. Lock your reviewed skills once (`lock` and commit `.cleat`),
then run the daily `verify` workflow above with `strict: true`.

It catches gaps that manual pinning can miss over time:

- **A skill added later without a lock.** `verify` checks every skill folder
  under `path` and fails if a new skill has no lockfile in `.cleat` (and a PR
  `scan` flags any unpinned links or packages it introduces).
- **A locked file or pinned target that changed.** Every file in the skill
  (including any bundled snapshot or archive) and every commit-pinned link is
  hashed in `.cleat`. If a file is edited without re-locking, or an immutable
  link starts serving different bytes, `verify` fails.
- **Remote content behind an unpinned link or package.** When a skill still
  contains an unpinned link or package and what it points to changes upstream,
  `verify` catches the drift even though the skill's files are unchanged.
- **Skipped checks.** With `strict: true`, a run fails if any locked link or
  package could not be fetched or looked up, so a green build never hides a
  partial check.

Even when everything passes, the job summary shows coverage counts for every
skill so you can see nothing was skipped:

```markdown
## Cleat verify

Checked 2 skill(s). Fails at **medium** or above.

| Skill | Result | Worst | Items | Coverage |
|---|---|---|---|---|
| .claude/skills/doc-helper | pass: unchanged since lock |  | 0 | links 2/2 compared; packages 1/1 compared |
| .claude/skills/release-notes | pass: unchanged since lock |  | 0 | links 1/1 compared; packages 0/0 compared |

A clean result means nothing was found from here, not that a skill is safe. Cleat reads skills; it never runs them.
```

## Show findings in the Security tab

GitHub code scanning can track Cleat's findings in the repository's
**Security** tab, where they can be dismissed with a reason and compared
between pull requests. Set `sarif: 'true'` and upload the file:

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  cleat:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: baulintech/cleat@v0.6.1
        id: cleat
        with:
          path: .claude/skills
          sarif: 'true'
      - if: always() && steps.cleat.outputs.sarif
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.cleat.outputs.sarif }}
          category: cleat
```

`always()` uploads the results even when Cleat fails the step. Each finding
at **low** or above becomes one result, on the file and line where Cleat
found it. Critical and high are errors, medium is a warning, and low is a
note. The rule ids are Cleat's own (`pipe-to-shell`, `paste-site`,
`receives-secrets` and so on), and their descriptions are the same text as
the JSON report. SARIF is written for `scan` only; the JSON report stays the
full record.

Code scanning is free for public repositories. Private repositories need
GitHub Code Security.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | A skill folder, or a folder of skills. Several paths can be given, one per line. |
| `command` | `scan` | `scan` checks each skill now; `verify` compares it with its committed lockfile. |
| `fail-on` | `high` (scan), `medium` (verify) | Fail at or above `info`, `low`, `medium`, `high` or `critical`. |
| `offline` | `false` | Fetch nothing. Checks the skill's own files and what they reference. |
| `strict` | `false` | `verify` only. Fail when any locked link the skill acts on, or any locked package, could not be compared this run. |
| `registry` | `true` | Look up npm and PyPI package names on the public registries. Set `false` if the names are confidential; those packages are then not checked. |
| `max-fetch` | `500` | Safety limit on links fetched per skill. |
| `state-dir` | nearest `.cleat` above each skill | Where lockfiles live, relative to the repository. |
| `annotate` | `true` | Add findings as annotations on the files. |
| `sarif` | `false` | Also write the findings as SARIF 2.1.0 for code scanning (`scan` only). |

## Outputs

| Output | What it holds |
|---|---|
| `skills` | Number of skills checked. |
| `failed` | Number of skills at or above the `fail-on` level. |
| `max-severity` | The worst severity across all skills. |
| `report` | Path to the full JSON report. |
| `sarif` | Path to the SARIF file, when `sarif` is `true`. |

To keep the full report:

```yaml
      - uses: baulintech/cleat@v0.6.1
        id: cleat
        with:
          path: .claude/skills
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cleat-report
          path: ${{ steps.cleat.outputs.report }}
```

## Limits

- A clean result means nothing was found from here, not that a skill is safe.
  A server can show a CI runner one thing and an agent another.
- Fetching happens from the runner. Skills that point at private or internal
  addresses are not fetched; Cleat refuses those by design.
- `verify` reports changes for the skill as a whole. Run `verify` locally for
  the line-by-line diff of a changed page.
