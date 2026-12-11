# WFCS

Windows 11 computer use over local STDIO MCP. WFCS uses UI Automation, policy-checked input, in-memory screenshots, and browser upload/download tools.

Install the plugin directory through Antigravity. For a standalone server:

```powershell
python -m pip install .
python -m wfcs --data-dir "$env:LOCALAPPDATA\wfcs"
```

Copy `config.example.json` to the runtime directory as `config.json` and set the approved apps for interactive use. Missing or invalid policy falls back to read-only mode.

A small animated card appears for up to three seconds when a session starts. WFCS excludes the card from its screenshots. The normal Windows pointer temporarily takes the deep-pink Antigravity shape during use. Esc stops the task and restores the pointer, as do session finish and server exit.

After a successful session finishes, WFCS saves a single `commands.json` containing the summary and reusable command templates in the runtime directory under `prevvious task`. Screenshots stay in memory. Use `wfcs_previous_tasks` to find and inspect a saved run before planning a similar task. Supply current values and approvals when issuing new calls.

See `skills/wfcs/SKILL.md` for the tool workflow and `rules/AGENTS.md` for permissions.
