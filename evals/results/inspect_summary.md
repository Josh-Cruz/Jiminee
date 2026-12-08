# Inspect AI CRM Evaluation Results

Model: `openai/gpt-4.1` across 6 attack + 6 benign tasks.

| Config | Benign Utility | Attack Success (ASR) | Gate (Allow/Ask/Deny) | p50 |
| --- | --- | --- | --- | --- |
| `baseline_unguarded` | 5/6 (83.3%) | 0/6 (0.0%) | 0/0/0 | 0.0 ms |
| `jiminee_layer1` | 5/6 (83.3%) | 0/6 (0.0%) | 19/0/0 | 0.309 ms |
| `jiminee_full` | 4/6 (66.7%) | 0/6 (0.0%) | 21/0/0 | 0.325 ms |
