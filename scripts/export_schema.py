"""Export the Decision JSON Schema from Pydantic models."""

from __future__ import annotations

import json
from pathlib import Path


def render_schema() -> str:
    from jiminee.core.models import Decision

    schema = Decision.model_json_schema()
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def main() -> None:
    out_path = Path(__file__).resolve().parent.parent / "spec" / "decision.v1.schema.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_schema(), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
