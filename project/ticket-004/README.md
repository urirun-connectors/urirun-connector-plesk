# Ticket 004: Publish the built frontend in cache html

- **ID**: ticket-004
- **Owner**: agent:claude-code
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Ticket-003 blocked the whole top-level `cache` directory. One site keeps its built
frontend in `cache/html`, so a publish would have sent new server code without
the matching frontend. No publish ran in between.

`cache/html` is allowed again. Everything else in `cache` stays blocked: runtime
state, databases and tokens. Files inside `cache/html` still pass the other rules.

## Acceptance criteria

- [x] AC-01: `cache/html` is published; the rest of `cache` is not.
- [x] AC-02: The connector tests pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
