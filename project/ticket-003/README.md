# Ticket 003: Never publish repository and runtime files

- **ID**: ticket-003
- **Owner**: agent:claude-code
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Publishing a source directory uploaded every file that the default exclude list
did not name: agent and governance files, the ticket index, caches and local
databases. A caller that passed its own exclude list lost the defaults as well.

One filter now applies to the plan, the SFTP upload and the FTP upload, whatever
the caller excludes:

- hidden files and directories, except `.htaccess`, `.well-known`, `.user.ini`
  and `.nojekyll`;
- repository tooling, databases, logs, lock files and private keys, by name;
- `cache`, `project` and `scripts`, only at the top of the source directory.

A site that serves one of these top-level directories must rename it.
Files that are already on a server are not removed.

The secret check reported `core.py` once it changed: a comparison with the
`__SSH_AGENT__` marker looked like a password literal. The marker is not a
secret. It is now one named constant; behaviour is unchanged.

## Acceptance criteria

- [x] AC-01: The plan and the SFTP upload contain the same publishable files.
- [x] AC-02: A caller's own exclude list does not switch the filter off.
- [x] AC-03: The connector tests pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
