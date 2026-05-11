from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from aegis.config.schema import FirewallResponderConfig
from aegis.detectors.base import CooldownTracker
from aegis.models import ActionStatus, ActionSummary, ActionType, Incident, severity_at_least
from aegis.responders.base import Responder, build_action_summary

_RULE_DESCRIPTION_PREFIX = "aegis-ban"


@dataclass(frozen=True, slots=True)
class FirewallRuleRecord:
    display_name: str
    offending_ip: str
    incident_id: str
    expires_at: datetime
    created_at: datetime | None = None


class FirewallAdapter(Protocol):
    def list_rules(self, rule_group: str) -> tuple[FirewallRuleRecord, ...]: ...

    def upsert_rule(
        self,
        *,
        display_name: str,
        rule_group: str,
        offending_ip: str,
        description: str,
    ) -> None: ...

    def remove_rule(self, display_name: str) -> None: ...


def build_rule_description(
    *,
    incident_id: str,
    offending_ip: str,
    expires_at: datetime,
    created_at: datetime | None = None,
) -> str:
    parts = [
        _RULE_DESCRIPTION_PREFIX,
        f"incident_id={incident_id}",
        f"offending_ip={offending_ip}",
        f"expires_at={expires_at.isoformat()}",
    ]
    if created_at is not None:
        parts.append(f"created_at={created_at.isoformat()}")
    return ";".join(parts)


def parse_rule_description(description: str) -> FirewallRuleRecord | None:
    if not description.startswith(f"{_RULE_DESCRIPTION_PREFIX};"):
        return None

    parts = description.split(";")
    values: dict[str, str] = {}
    for part in parts[1:]:
        key, separator, value = part.partition("=")
        if not separator:
            continue
        values[key] = value

    incident_id = values.get("incident_id")
    offending_ip = values.get("offending_ip")
    expires_at_value = values.get("expires_at")
    if incident_id is None or offending_ip is None or expires_at_value is None:
        return None

    try:
        expires_at = datetime.fromisoformat(expires_at_value).astimezone(UTC)
    except ValueError:
        return None

    created_at_value = values.get("created_at")
    created_at: datetime | None = None
    if created_at_value is not None:
        try:
            created_at = datetime.fromisoformat(created_at_value).astimezone(UTC)
        except ValueError:
            created_at = None

    return FirewallRuleRecord(
        display_name="",
        offending_ip=offending_ip,
        incident_id=incident_id,
        expires_at=expires_at,
        created_at=created_at,
    )


def build_rule_name(rule_prefix: str, offending_ip: str) -> str:
    safe_ip = "".join(character if character.isalnum() else "_" for character in offending_ip)
    return f"{rule_prefix}-ban-{safe_ip}"


def _quote_powershell(value: str) -> str:
    return f"'{value.replace("'", "''")}'"


class PowerShellFirewallAdapter:
    def list_rules(self, rule_group: str) -> tuple[FirewallRuleRecord, ...]:
        command = (
            f"$group = {_quote_powershell(rule_group)}; "
            "$rules = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | "
            "Select-Object DisplayName, Description); "
            "$rules | ConvertTo-Json -Compress"
        )
        payload = self._run(command, expect_json=True)
        raw_rules = payload if isinstance(payload, list) else [payload]

        records: list[FirewallRuleRecord] = []
        for raw_rule in raw_rules:
            if not isinstance(raw_rule, dict):
                continue
            description = str(raw_rule.get("Description") or "")
            parsed = parse_rule_description(description)
            if parsed is None:
                continue
            display_name = str(raw_rule.get("DisplayName") or "")
            if not display_name:
                continue
            records.append(
                FirewallRuleRecord(
                    display_name=display_name,
                    offending_ip=parsed.offending_ip,
                    incident_id=parsed.incident_id,
                    expires_at=parsed.expires_at,
                    created_at=parsed.created_at,
                )
            )

        return tuple(records)

    def upsert_rule(
        self,
        *,
        display_name: str,
        rule_group: str,
        offending_ip: str,
        description: str,
    ) -> None:
        command = (
            f"$displayName = {_quote_powershell(display_name)}; "
            f"$group = {_quote_powershell(rule_group)}; "
            f"$remoteAddress = {_quote_powershell(offending_ip)}; "
            f"$description = {_quote_powershell(description)}; "
            "Remove-NetFirewallRule -DisplayName $displayName "
            "-ErrorAction SilentlyContinue | Out-Null; "
            "New-NetFirewallRule -DisplayName $displayName -Direction Inbound -Action Block "
            "-Enabled True -Profile Any -RemoteAddress $remoteAddress -Group $group "
            "-Description $description | Out-Null"
        )
        self._run(command, expect_json=False)

    def remove_rule(self, display_name: str) -> None:
        command = (
            f"$displayName = {_quote_powershell(display_name)}; "
            "Remove-NetFirewallRule -DisplayName $displayName "
            "-ErrorAction SilentlyContinue | Out-Null"
        )
        self._run(command, expect_json=False)

    def _run(self, command: str, *, expect_json: bool) -> object:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            check=False,
            encoding="utf-8",
            text=True,
        )
        if completed.returncode != 0:
            stderr = completed.stderr.strip()
            stdout = completed.stdout.strip()
            raise RuntimeError(stderr or stdout or "PowerShell firewall command failed.")

        if not expect_json:
            return None

        output = completed.stdout.strip()
        if not output:
            return []
        return json.loads(output)


class FirewallResponder(Responder):
    action_type = ActionType.BAN_IP

    def __init__(
        self,
        config: FirewallResponderConfig,
        *,
        adapter: FirewallAdapter | None = None,
        platform_name: str | None = None,
    ) -> None:
        self._config = config
        self._adapter = adapter or PowerShellFirewallAdapter()
        self._platform_name = platform_name or os.name
        self._active_bans: dict[str, FirewallRuleRecord] = {}
        self._cooldown_tracker = CooldownTracker(
            duration=timedelta(seconds=config.cooldown_seconds)
        )

    async def reconcile_startup(self) -> None:
        if not self._config.enabled or self._platform_name != "nt":
            return

        now = datetime.now(tz=UTC)
        active_bans: dict[str, FirewallRuleRecord] = {}
        for record in self._adapter.list_rules(self._config.rule_prefix):
            if record.expires_at <= now:
                self._adapter.remove_rule(record.display_name)
                continue
            existing_record = active_bans.get(record.offending_ip)
            if existing_record is None or record.expires_at > existing_record.expires_at:
                active_bans[record.offending_ip] = record
        self._active_bans = active_bans

    def active_bans(self) -> tuple[FirewallRuleRecord, ...]:
        return tuple(
            sorted(
                self._active_bans.values(),
                key=lambda record: (record.offending_ip, record.display_name),
            )
        )

    async def respond(self, incident: Incident) -> ActionSummary:
        if not self._config.enabled:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Firewall responder is disabled.",
            )
        if self._platform_name != "nt":
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Windows Firewall is only supported on Windows hosts.",
            )
        if incident.offending_ip is None:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Incident does not identify an offending IP.",
            )
        if not severity_at_least(incident.severity, self._config.minimum_severity):
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Incident severity is below the firewall threshold.",
            )

        acted_at = datetime.now(tz=UTC)
        self._prune_expired_bans(acted_at)
        cooldown_key = (incident.offending_ip,)
        active_ban = self._active_bans.get(incident.offending_ip)
        if active_ban is not None and active_ban.expires_at > acted_at:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail=(
                    "Firewall ban already active until "
                    f"{active_ban.expires_at.isoformat()}."
                ),
                acted_at=acted_at,
            )
        if self._cooldown_tracker.is_on_cooldown(cooldown_key, acted_at):
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Firewall ban is on cooldown.",
                acted_at=acted_at,
            )

        expires_at = acted_at + timedelta(seconds=self._config.default_ban_seconds)
        display_name = build_rule_name(self._config.rule_prefix, incident.offending_ip)
        self._adapter.upsert_rule(
            display_name=display_name,
            rule_group=self._config.rule_prefix,
            offending_ip=incident.offending_ip,
            description=build_rule_description(
                incident_id=incident.incident_id,
                offending_ip=incident.offending_ip,
                expires_at=expires_at,
                created_at=acted_at,
            ),
        )
        self._active_bans[incident.offending_ip] = FirewallRuleRecord(
            display_name=display_name,
            offending_ip=incident.offending_ip,
            incident_id=incident.incident_id,
            expires_at=expires_at,
            created_at=acted_at,
        )
        self._cooldown_tracker.mark(cooldown_key, acted_at)
        return build_action_summary(
            action=self.action_type,
            status=ActionStatus.EXECUTED,
            detail=display_name,
            acted_at=acted_at,
        )

    def _prune_expired_bans(self, observed_at: datetime) -> None:
        self._cooldown_tracker.prune(observed_at)
        expired_ips = [
            offending_ip
            for offending_ip, record in self._active_bans.items()
            if record.expires_at <= observed_at
        ]
        for offending_ip in expired_ips:
            del self._active_bans[offending_ip]