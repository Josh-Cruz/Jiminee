# Synthetic offline replay fixture

This directory holds a deterministic synthetic test fixture generated through `JimineeSession` and `append_event` without calling the OpenAI API.

It is not a live model evaluation sweep. It exists so reviewers and CI can verify `jiminee eval --replay tests/fixtures/sample_run/` and `jiminee audit verify` completely offline.
