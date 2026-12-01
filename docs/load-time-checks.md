# Checking skills when they load

`cleat verify` compares a skill with what you approved, but only when it runs.
If someone edits an installed skill between runs, an agent can load the
changed version before anyone checks. OWASP's Agentic Skills Top 10 describes
this as Hot-Reload Abuse ([AST07](https://github.com/OWASP/www-project-agentic-skills-top-10/blob/main/ast07.md)),
and the OWASP AI Agent Security Cheat Sheet recommends verifying the hash each
time a skill is loaded.

This page shows how to run Cleat at load time in Claude Code, and how to make
installed skills harder to change in the first place.

## 1. Lock the skills you have reviewed

```bash
node skills/cleat/scripts/cleat.mjs lock .claude/skills/some-skill
```

Run it from your project folder. The lock is stored in `.cleat/`, which you can
commit. A skill without a lock cannot be checked; the hook lists those skills.

## 2. Register the hook

Add this to `.claude/settings.json` in your project (or `~/.claude/settings.json`
for every project). Change the path to where Cleat is installed.

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          { "type": "command", "command": "node \"$CLAUDE_PROJECT_DIR/.claude/skills/cleat/scripts/claude-code-hook.mjs\"", "timeout": 120 }
        ]
      }
    ],
    "ConfigChange": [
      {
        "matcher": "skills",
        "hooks": [
          { "type": "command", "command": "node \"$CLAUDE_PROJECT_DIR/.claude/skills/cleat/scripts/claude-code-hook.mjs\"", "timeout": 120 }
        ]
      }
    ]
  }
}
```

What each part does:

| Event | What Cleat does | Can it stop the skill? |
|---|---|---|
| `SessionStart` | Checks every locked skill in `.claude/skills` and `~/.claude/skills`. If one changed, it tells Claude not to use it until you have reviewed and re-locked it. | No. Claude Code does not let this event block, so this is a warning. |
| `ConfigChange` with matcher `skills` | Runs when skills change during a session. If a locked skill no longer matches its lock, the hook exits with code 2, which blocks the change from taking effect. | Yes. |

The hook runs `cleat verify --offline` on each skill: it compares the skill's
own files and the links and packages it references, without fetching
anything, so it adds about a second per skill. It does not check whether
remote content behind a link has changed. Keep a full `cleat verify` in CI for
that.

To check skills kept somewhere else, list the folders in `CLEAT_SKILL_DIRS`,
separated by `:` (`;` on Windows).

## 3. Make installed skills read-only to the agent

A check that runs at load time is stronger when the agent cannot edit the
skill at all. After you review and lock a skill:

```bash
chmod -R a-w .claude/skills/some-skill        # macOS and Linux
```

```powershell
attrib +R .claude\skills\some-skill\* /S      # Windows
```

Remove the read-only setting before updating the skill, review the update,
lock it again, and set it back. In production, also turn off any setting that
reloads skills while the agent is running.

## Limits

- The hook only knows about skills that have a lock. Unlocked skills are listed
  but not blocked.
- `SessionStart` can only warn. Blocking happens on `ConfigChange`.
- These events are part of Claude Code. Other agents need their own hook or a
  wrapper that runs `cleat verify --offline` before skills are loaded.
- A matching lock shows the skill is unchanged since you approved it, not that
  it was safe when you approved it.
