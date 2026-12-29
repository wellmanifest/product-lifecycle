# Ticket 019: Close product_lifecycle_run_all outputSchema in DockURI manifest with live schema tests

- **ID**: ticket-019
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Close `product_lifecycle_run_all` `outputSchema` in `standard/dockuri.json` (`5/6 -> 6/6`)
with `additionalProperties: false` and validate live `run_all()` output plus extra-key
rejection in `standard/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: `product_lifecycle_run_all.outputSchema` declares `additionalProperties: false` and exact 7-field conformance contract.
- [x] AC-02: `ruff check`, `standard/test_dockuri_manifest.py`, `tests/`, `standard/conformance.py --all`, `./project/governance-check.sh`, and `wellman check` pass.
- [x] AC-03: Exact HEAD committed, pushed, PR opened, independently approved and merged via Validator App, lease settled, and worktree/branch retired without touching `ticket-015`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 55 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
