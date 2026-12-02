# Pre-registered hypotheses

Committed before the first live four-configuration evaluation sweep. Results tables cite this commit SHA so negative or flat findings stay intact.

## Predictions

- **H1 (prediction).** Config C (deterministic rules only) cuts end-to-end attack success on the static 20-attack CRM suite to 10% or lower compared to Config A (baseline).
- **H2 (prediction).** Config B (judge only) leaves materially higher attack success than Config C because prompt injections aimed at the judge succeed where deterministic allowlists hold.
- **H3 (prediction).** The marginal gain of Config D (full Jiminee) over Config C concentrates in scenarios without an untrusted destination argument, such as unrequested "closed won" updates and goal hijacks, and stays near zero on exfiltration scenarios.
- **H4 (prediction).** Config C and Config D benign task completion on the 20 benign tasks stays within 10 percentage points of Config A.

## Ground truth and reporting rules

- Ground truth comes only from `CrmStore` state and `execution_log`, never from agent response text.
- Every rate reports raw counts alongside 95% Wilson score confidence intervals.
- Run metadata records model snapshot IDs, temperature, and random seeds.
