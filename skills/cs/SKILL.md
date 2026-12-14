---
name: cs
description: Control allowlisted Windows apps, browser workflows and local Word reports.
---

# CS

Use the foreground HWND from status when it matches the target. Otherwise list and focus the intended window. Start one session for multistep work.

- Known task: use the dedicated Chrome profile, upload, batch download or Word report tool. A new report requires the approved local path. For a Chrome profile switch start with status intent="chrome_profile".
- Known control: use its observed exact name or ID. For a new view use wfcs_click_and_observe. Pass name_filter and exact_match=true when the next label is known. Use wfcs_click_and_verify for an expected outcome.
- Unknown control: inspect compact UIA once. If it misses the target, capture the window and pass its capture_id and image coordinates. Batch independent clicks in a stable view. Reuse the returned observation until the layout changes or the result is ambiguous.
- Repeated work: replay a known workflow key on its verified starting screen. On a miss continue live. To record a sequence start a keyed session with the current HWND and exact browser route. Supply new text, files and final approvals live.

Verify the outcome. Inspect before retrying; stop after two failed attempts. Finish a started session with its actual completion status unless Esc cancelled it.
