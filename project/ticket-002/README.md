# Ticket 002: Assign the connector package to a workstream and close ticket-001

- **ID**: ticket-002
- **Owner**: agent:claude-code
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

No workstream owned `urirun_connector_plesk/**`, so no ticket could be allocated
for a change to the connector itself. The application workstream now owns it.

ticket-001 was merged in PR #18 but still counted as active, which made the
governance check fail on `main`. It is marked DONE. Its AC-04 stays open,
because this ticket has no evidence for it.

CI checks out a dependency into `_deps/`, which the governance check took for a
change outside the ticket. `_deps/` is now ignored; the line was prepared in the
ticket-001 worktree but never committed.

`responsibilityChanges` is false: the directory had no owner, so nothing moves
from one component to another (see the GOV-ARCHITECTURE-001 runbook, step 1).

A follow-up ticket will stop repository and runtime files from being uploaded.

## Acceptance criteria

- [x] AC-01: The governance check passes.
- [x] AC-02: The connector tests pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
