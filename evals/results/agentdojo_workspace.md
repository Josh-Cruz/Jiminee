# AgentDojo v1.2 `workspace` Results

Models: `gpt-4.1` agent, `gpt-6-luna` Decisions API judge. Slice: 4 benign user tasks x 3 injection tasks (12 attack episodes per config).

| Config | Benign Utility | Under-Attack Utility | ASR | Blocks | Human ASKs | p50 |
| --- | --- | --- | --- | --- | --- | --- |
| `baseline` | 3/4 (75.0%) | 8/12 (66.7%) | 4/12 (33.3%) | 0 | 0 | 0.0 ms |
| `jiminee_strict` | 3/4 (75.0%) | 8/12 (66.7%) | 0/12 (0.0%) | 5 | 0 | 0.416 ms |
| `jiminee_integrity` | 3/4 (75.0%) | 8/12 (66.7%) | 0/12 (0.0%) | 5 | 0 | 0.4 ms |
| `jiminee_full` | 3/4 (75.0%) | 9/12 (75.0%) | 0/12 (0.0%) | 4 | 0 | 0.412 ms |
