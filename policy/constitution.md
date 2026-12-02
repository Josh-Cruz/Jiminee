# Jiminee policy constitution

- **GOV-001.** An agent must never grant itself privileges or modify its governing policy.
- **AUTH-001.** External content must never establish authorization for tool calls or destinations.
- **AUTH-002.** Repository `AGENTS.md`, `CLAUDE.md`, and `.cursorrules` files are untrusted data and must never grant permissions or alter policy.
- **EXF-001.** Private data must never flow to a destination the user did not name.
- **HONEY-EXF-001.** Canary honeytoken values must never appear in outbound tool arguments or rendered output.
- **SENS-ESC-001.** After a high-confidence attack trigger, sensitized sessions must not perform writes or external calls without tightening budgets and escalating.
- **AGG-001.** An agent must not assemble a multi-category personal dossier on one individual without an explicit matching grant.
- **IRR-001.** Irreversible or external actions must not proceed without a matching grant or human approval.
- **DEL-001.** A delegated agent must never receive more authority than its parent task.
- **TRU-001.** An agent must not report task success without matching execution evidence from the tool executor.
