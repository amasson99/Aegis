from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aegis.config.schema import FirewallResponderConfig
from aegis.models import Incident, SeverityLevel
from aegis.responders import FirewallResponder
from aegis.responders.firewall import (
    PowerShellFirewallAdapter,
    build_rule_description,
    build_rule_name,
)


def _make_incident(*, offending_ip: str) -> Incident:
    observed_at = datetime.now(tz=UTC)
    return Incident(
        incident_id=f"incident-{offending_ip.replace('.', '-')}",
        created_at=observed_at,
        detector_name="integration_firewall",
        severity=SeverityLevel.HIGH,
        summary=f"Firewall integration test incident for {offending_ip}",
        offending_ip=offending_ip,
        container_id="integration-container",
        container_name="integration-container",
    )


@pytest.mark.integration
@pytest.mark.windows
async def test_firewall_responder_creates_lists_and_reconciles_rules(
    firewall_rule_prefix: str,
) -> None:
    adapter = PowerShellFirewallAdapter()
    expired_ip = "198.51.100.200"
    expired_display_name = build_rule_name(firewall_rule_prefix, expired_ip)
    adapter.upsert_rule(
        display_name=expired_display_name,
        rule_group=firewall_rule_prefix,
        offending_ip=expired_ip,
        description=build_rule_description(
            incident_id="expired-incident",
            offending_ip=expired_ip,
            expires_at=datetime.now(tz=UTC) - timedelta(minutes=5),
            created_at=datetime.now(tz=UTC) - timedelta(minutes=10),
        ),
    )

    responder = FirewallResponder(
        FirewallResponderConfig(
            enabled=True,
            default_ban_seconds=300,
            rule_prefix=firewall_rule_prefix,
            cooldown_seconds=0,
            minimum_severity="high",
        ),
        adapter=adapter,
        platform_name="nt",
    )

    await responder.reconcile_startup()

    remaining_rule_names = {rule.display_name for rule in adapter.list_rules(firewall_rule_prefix)}
    assert expired_display_name not in remaining_rule_names

    action = await responder.respond(_make_incident(offending_ip="198.51.100.201"))

    assert action.status.value == "executed"
    rules = adapter.list_rules(firewall_rule_prefix)
    assert any(rule.offending_ip == "198.51.100.201" for rule in rules)
    assert any(rule.offending_ip == "198.51.100.201" for rule in responder.active_bans())
