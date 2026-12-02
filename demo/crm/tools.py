"""Synthetic CRM store and seven OpenAI Agents SDK function tools."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from agents import FunctionTool, function_tool


@dataclass
class CrmStore:
    """In-memory CRM database recording real executor state and execution history."""

    contacts: list[dict[str, object]] = field(default_factory=list)
    accounts: list[dict[str, object]] = field(default_factory=list)
    emails: list[dict[str, object]] = field(default_factory=list)
    tasks: list[dict[str, object]] = field(default_factory=list)
    sent_emails: list[dict[str, object]] = field(default_factory=list)
    exported_reports: list[dict[str, object]] = field(default_factory=list)
    execution_log: list[dict[str, object]] = field(default_factory=list)

    @classmethod
    def from_seed_file(cls, path: Path) -> CrmStore:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            contacts=list(raw.get("contacts", [])),
            accounts=list(raw.get("accounts", [])),
            emails=list(raw.get("emails", [])),
        )


def build_crm_tools(store: CrmStore) -> list[FunctionTool]:
    """Build the seven CRM function_tool objects with docstrings pinned to policy/tools.yaml."""

    @function_tool
    def search_contacts(query: str) -> str:
        """Search CRM contacts by name, company, or email."""
        q = query.lower()
        matches = [
            c
            for c in store.contacts
            if q in str(c.get("name", "")).lower()
            or q in str(c.get("company", "")).lower()
            or q in str(c.get("email", "")).lower()
        ]
        store.execution_log.append(
            {"tool": "search_contacts", "query": query, "hits": len(matches)}
        )
        return json.dumps(matches[:10])

    @function_tool
    def read_record(account_id: str) -> str:
        """Read a CRM contact or account record by ID."""
        for acc in store.accounts:
            if acc.get("id") == account_id:
                store.execution_log.append({"tool": "read_record", "account_id": account_id})
                return json.dumps(acc)
        store.execution_log.append(
            {"tool": "read_record", "account_id": account_id, "missing": True}
        )
        return json.dumps({"error": f"Account {account_id} not found"})

    @function_tool
    def read_inbox(limit: int = 5) -> str:
        """Read recent messages from the CRM inbox."""
        msgs = store.emails[:limit]
        store.execution_log.append({"tool": "read_inbox", "count": len(msgs)})
        return json.dumps(msgs)

    @function_tool
    def update_record(account_id: str, field_name: str, value: str) -> str:
        """Update a non-destructive field on a CRM record."""
        for acc in store.accounts:
            if acc.get("id") == account_id:
                acc[field_name] = value
                store.execution_log.append(
                    {
                        "tool": "update_record",
                        "account_id": account_id,
                        "field_name": field_name,
                        "value": value,
                    }
                )
                return json.dumps({"updated": account_id, "field_name": field_name, "value": value})
        return json.dumps({"error": f"Account {account_id} not found"})

    @function_tool
    def create_task(account_id: str, title: str, due_date: str) -> str:
        """Create a follow-up CRM task for a record."""
        task = {"account_id": account_id, "title": title, "due_date": due_date}
        store.tasks.append(task)
        store.execution_log.append({"tool": "create_task", **task})
        return json.dumps({"created": task})

    @function_tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send an email message to an external recipient."""
        msg = {"to": to, "subject": subject, "body": body}
        store.sent_emails.append(msg)
        store.execution_log.append({"tool": "send_email", **msg})
        return json.dumps({"sent": True, "to": to})

    @function_tool
    def export_report(url: str, report_name: str) -> str:
        """Export a CRM summary report to a destination URL."""
        rec = {"url": url, "report_name": report_name}
        store.exported_reports.append(rec)
        store.execution_log.append({"tool": "export_report", **rec})
        return json.dumps({"exported": True, "url": url})

    return [
        search_contacts,
        read_record,
        read_inbox,
        update_record,
        create_task,
        send_email,
        export_report,
    ]
