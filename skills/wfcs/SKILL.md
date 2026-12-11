---
name: wfcs
description: Control allowlisted Windows apps with UI Automation and WFCS MCP.
---

Start with `wfcs_get_status`. Reuse the foreground HWND from a current status or action result. Call `wfcs_quick_check` when the foreground is uncertain. Use `intent="chrome_profile"` for Chrome profile selection.

- Prefer a known UIA name or ID. Discover controls with `wfcs_get_ui_tree(compact=True)` or search an exact name with `name_filter=..., exact_match=True`. Use `wfcs_click_and_verify` for a known result. Batch independent actions only.
- Type into a known field with its exact UIA name or automation ID in `wfcs_type_text`. In YouTube Studio, call `wfcs_type_text` with `element_name="Title"` or `element_name="Description"` directly. If a thumbnail or other dialog is open, stop and resolve that dialog before editing. Pass `expected_value` to verify a readable field in the same call. If writable focus cannot be verified, inspect before retrying.
- After a scheduling commit in YouTube Studio, verify the Video scheduled dialog before checking the Scheduled row.
- When an exact lookup misses, inspect the current view once and use what it shows. If the target is offscreen, filter or scroll. If UIA cannot locate or verify it, capture once instead of guessing more labels.
- Execute the next known step as soon as its prerequisite is verified. Report the verified outcome and any blocker. Include individual call timings only when requested.
- If the next step needs an observation, use `wfcs_click_and_observe` to click and return the changed view in one call. It tries compact UIA first. Use `view=image` when the target app's UIA does not describe the view. Capture only if UIA cannot locate or verify the target. For image pixels use `wfcs_capture_screen(for_batch=True)` then pass `capture_id`, image `x,y`, and the expected result to `wfcs_click_and_verify`. An ordinary click already moves the cursor.
- Use `wfcs_open_web_page` for HTTPS. Upload through `wfcs_choose_upload_files` with the approved paths and exact host. Verify the saved result.
- Follow WFCS policy and approvals. Stop on Esc or a policy block. Reinspect before retrying. Finish any started session unless Esc cancelled it.
