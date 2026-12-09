# QA log: SARIF output (issue #9)

Date: 9 December 2026. Node.js 22.23.5 on Linux. Base: `main` at 9982a9e (Cleat 0.3.0).

## What changed

- `cleat scan --sarif FILE` writes the findings as SARIF 2.1.0, built from the JSON report (`skills/cleat/scripts/lib/sarif.mjs`).
- The GitHub Action has a `sarif` input and a `sarif` output with the file's path.
- Scan results, verdicts and exit codes are unchanged. SARIF is only written when asked for.

## Before and after

| Check | Before (main) | After (this branch) |
|---|---|---|
| `node --test` | 54 tests, 54 pass, 0 fail | 59 tests, 59 pass, 0 fail (5 new in `test/sarif.test.mjs`) |
| Red-team suite (`node qa/redteam/run.mjs`) | 37 malicious: 31 caught, 3 under-rated, 3 missed. 11 controls: 9 pass, 2 noisy, 0 false alarms | Identical |
| `scan --sarif` on `remote-loader-skill` (offline) | Option did not exist (exit 2, "Unknown option") | Exit 1 as before; 16 results, 14 rules |
| `scan --sarif` on `benign-skill` (offline) | Option did not exist | Exit 0 as before; 1 result (low, note) |
| `scan --json` output with and without `--sarif` | n/a | Identical apart from `generatedAt` (tested) |
| Action with `sarif: true` on both fixtures | Input did not exist | 17 results across both skills; output `sarif=` set |

## Schema validation

The test suite checks the parts of the SARIF 2.1.0 schema Cleat uses
(required properties, allowed property names, levels, `ruleIndex`, relative
URIs, line numbers), because Cleat has no dependencies.

As a one-off check outside the repository, the four files above (CLI on each
fixture, the Action's combined file, and an online scan of `skills/cleat`)
were also validated against the full published schema
(`https://json.schemastore.org/sarif-2.1.0.json`) with Ajv 8. All four were
valid.

The new tests were checked to fail on broken output: mapping a severity to a
level SARIF does not allow failed 3 of 5, and an off-by-one `ruleIndex` failed
4 of 5.

## Not tested here

- A real upload to GitHub code scanning. The CI workflow now runs the Action
  with `sarif: 'true'` on Linux, macOS and Windows and checks the file, but
  does not upload it.
