# Dashboard rule library implementation plan

**Goal:** Give dashboard administrators a GGR source editor, single and bulk
imports, folder import, and an export containing the enabled library entries.

**Architecture:** Store source in SQLite and validate it with the existing
GGR compiler. The signed rule pack workflow remains the agent activation path.

- [x] Add role checks and transactional imports. Test that an invalid file
  rejects the whole import and duplicate IDs cannot enter the library.
- [x] Add editing and enable or disable controls. Test that the enabled
  export contains saved enabled sources only.
- [x] Add the Rules route and document how to take an export through signing.
