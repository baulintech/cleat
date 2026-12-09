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
      - uses: baulintech/cleat@v0.3.0
        with:
          path: .claude/skills
```

The step fails when a skill has anything rated **high** or above. Change that
with `fail-on`.

Pin actions you did not write. For a security check this matters more, not
less: replace `@v0.3.0` with the full commit SHA of that release, so the code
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

2. Verify in CI, on pull requests and on a schedule, so upstream changes are
   caught even when nobody touches the repository:

   ```yaml
   on:
     pull_request:
     schedule:
       - cron: '17 6 * * 1'
   jobs:
     cleat:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v4
         - uses: baulintech/cleat@v0.3.0
           with:
             path: .claude/skills
             command: verify
   ```

The step fails at **medium** or above, which includes any edit to a locked
skill's own files. After you review a change, lock again and commit the new
lockfile.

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
      - uses: baulintech/cleat@v0.3.0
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
      - uses: baulintech/cleat@v0.3.0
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
