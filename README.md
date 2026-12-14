# CS

Windows 11 computer use over local STDIO MCP. CS uses UI Automation, policy-checked input, in-memory screenshots, and browser upload/download tools.

Use Python 3.11 or later and make sure `python --version` works from PATH. From this directory, install CS and its dependencies:

```powershell
python -m pip install .
```

Install the plugin directory through Antigravity. If you just added Python to PATH, restart Antigravity so it can find `python`. Antigravity uses that same Python installation to launch CS.

For a standalone server:

```powershell
python -m wfcs --data-dir "$env:LOCALAPPDATA\wfcs"
```

Copy `config.example.json` to the runtime directory as `config.json` and set the approved apps for interactive use. Missing or invalid policy falls back to read-only mode.

A small animated card appears for up to three seconds when a session starts. CS excludes the card from its screenshots. The normal Windows pointer temporarily takes the deep-pink Antigravity shape during use. Esc stops the task and restores the pointer, as do session finish and server exit.

After a successful session, CS saves a redacted audit summary in the runtime directory. A session started with a workflow key also saves a verified click prefix in workflows/<key>.json. Reuse the key with wfcs_replay_workflow from the original screen. Supply current text, files and final actions live.

See `skills/cs/SKILL.md` for the tool workflow and `rules/AGENTS.md` for permissions.
