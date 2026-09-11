"""Escalation webhook delivery client for Slack, Discord, and generic endpoints."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable

import httpx

from triagelattice.integrations.common import (
    DEFAULT_TIMEOUT,
    _USER_AGENT,
    _now_ms,
    validate_webhook_url,
)


class WebhookNotifier:
    """Turn an escalation into a Slack or Discord message.

    The payload is *rich* on purpose: a human being woken by a phone needs the
    incident id, the address the containment would touch, how far it would
    reach, and which rule demanded a decision — in that order, before any
    narrative.  The shape is chosen from the URL, because an operator pastes a
    URL and does not want to also declare a vendor.
    """

    name = "webhook"

    def __init__(
        self,
        url_getter: Callable[[], str],
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.url_getter = url_getter
        self.timeout = float(timeout)
        self.transport = transport
        self.attempts = 0
        self.delivered = 0
        self.failed = 0
        self.last: dict[str, Any] | None = None

    @staticmethod
    def kind(url: str) -> str:
        target = str(url or "").lower()
        if "hooks.slack.com" in target:
            return "slack"
        if "discord.com/api/webhooks" in target or "discordapp.com/api/webhooks" in target:
            return "discord"
        return "generic" if target.startswith(("http://", "https://")) else "none"

    @staticmethod
    def _field(name: str, value: Any) -> dict[str, Any]:
        return {"name": name, "value": str(value if value not in (None, "") else "—"), "inline": True}

    @staticmethod
    def _slack_field(name: str, value: Any) -> dict[str, Any]:
        val = str(value if value not in (None, "") else "—")
        return {"type": "mrkdwn", "text": f"*{name}*\n{val}"}

    @classmethod
    def build_payload(cls, kind: str, escalation: dict[str, Any], test: bool = False) -> dict[str, Any]:
        """The escalation, as the four facts a human needs and nothing else."""
        incident_id = escalation.get("incident_id") or escalation.get("run_id") or "—"
        target = escalation.get("target") or escalation.get("anchor_host") or "—"
        blast = escalation.get("blast_radius")
        blast_text = f"{blast} host(s)" if isinstance(blast, int) else "—"
        rule = escalation.get("rule_evaluated") or escalation.get("rule") or "—"
        action = escalation.get("action") or escalation.get("action_summary") or "—"
        severity = escalation.get("severity") or "—"
        reason = str(escalation.get("reason") or "").strip()
        title = "TriageLattice test webhook" if test else f"Human approval required — {incident_id}"
        lead = (
            "This is a delivery test. No incident is pending."
            if test
            else "PolicyGuardian returned **ESCALATE**. Nothing has been executed."
        )

        if kind == "slack":
            blocks: list[dict[str, Any]] = [
                {"type": "header", "text": {"type": "plain_text", "text": title, "emoji": False}},
                {"type": "section", "text": {"type": "mrkdwn", "text": lead}},
                {
                    "type": "section",
                    "fields": [
                        cls._slack_field("Incident", incident_id),
                        cls._slack_field("Target IP", target),
                        cls._slack_field("Blast radius", blast_text),
                        cls._slack_field("Policy rule", rule),
                        cls._slack_field("Proposed action", action),
                        cls._slack_field("Severity", severity),
                    ],
                },
            ]
            if reason:
                blocks.append(
                    {"type": "context", "elements": [{"type": "mrkdwn", "text": f"_{reason[:280]}_"}]}
                )
            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": "TriageLattice · policy-governed micro-SOC · "
                            "the LLM never authorises; a human does.",
                        }
                    ],
                }
            )
            return {"text": title, "blocks": blocks}

        if kind == "discord":
            fields = [
                {"name": "Incident", "value": str(incident_id), "inline": True},
                {"name": "Target IP", "value": str(target), "inline": True},
                {"name": "Blast radius", "value": blast_text, "inline": True},
                {"name": "Policy rule", "value": str(rule), "inline": True},
                {"name": "Proposed action", "value": str(action), "inline": True},
                {"name": "Severity", "value": str(severity), "inline": True},
            ]
            return {
                "content": title,
                "embeds": [
                    {
                        "title": title,
                        "description": (lead + (f"\n\n{reason[:280]}" if reason else "")),
                        "color": 0xF43F5E,
                        "fields": fields,
                        "footer": {"text": "TriageLattice · nothing was executed"},
                    }
                ],
            }

        return {
            "event": "escalation.required",
            "incident_id": incident_id,
            "target_ip": target,
            "blast_radius": blast,
            "policy_rule": rule,
            "action": action,
            "severity": severity,
            "reason": reason[:280],
            "test": test,
        }

    async def send(self, escalation: dict[str, Any], test: bool = False) -> dict[str, Any]:
        """POST the payload.  Returns a delivery record; never raises."""
        url = str(self.url_getter() or "").strip()
        kind = self.kind(url)
        if not url or kind == "none":
            return {
                "ok": False,
                "configured": False,
                "kind": "none",
                "error": "no webhook URL configured",
                "latency_ms": None,
            }
        # Second gate, on the way *out*.  The save path already refuses an
        # internal destination, but the stored URL can predate that check or
        # arrive from a hand-edited config file or a restored credential
        # vault.  A delivery must never be the thing that discovers it.
        try:
            url = validate_webhook_url(url)
        except ValueError as exc:
            return {
                "ok": False,
                "configured": True,
                "kind": kind,
                "status": None,
                "latency_ms": None,
                "at": time.time(),
                "test": test,
                "error": f"refused: {exc}"[:200],
            }
        payload = self.build_payload(kind, escalation, test=test)
        self.attempts += 1
        started = _now_ms()
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, headers={"User-Agent": _USER_AGENT}, transport=self.transport
            ) as client:
                resp = await asyncio.wait_for(
                    client.post(url, json=payload), timeout=self.timeout * 1.5
                )
            latency = round(_now_ms() - started, 1)
            record = {
                "ok": 200 <= resp.status_code < 300,
                "configured": True,
                "kind": kind,
                "status": resp.status_code,
                "latency_ms": latency,
                "at": time.time(),
                "test": test,
                "error": None if resp.status_code < 400 else f"HTTP {resp.status_code}: {resp.text[:120]}",
            }
        except asyncio.TimeoutError:
            record = {
                "ok": False,
                "configured": True,
                "kind": kind,
                "status": None,
                "latency_ms": round(_now_ms() - started, 1),
                "at": time.time(),
                "test": test,
                "error": f"timeout after {self.timeout:.1f}s",
            }
        except Exception as exc:  # noqa: BLE001
            record = {
                "ok": False,
                "configured": True,
                "kind": kind,
                "status": None,
                "latency_ms": round(_now_ms() - started, 1),
                "at": time.time(),
                "test": test,
                "error": f"{type(exc).__name__}: {exc}"[:160],
            }
        self.last = record
        if record["ok"]:
            self.delivered += 1
        else:
            self.failed += 1
        return record


__all__ = ["WebhookNotifier"]
