"""Unit tests for AlertManager debounce, re-arm, and escalation."""

from __future__ import annotations

from safevault.alerts import AlertManager
from safevault.detector import Assessment, Indicator
from safevault.features import Features


def _feats(**kwargs) -> Features:
    base = dict(
        n_events=50,
        unique_files=40,
        events_per_sec=20.0,
        n_modified=40,
        n_created=0,
        n_deleted=0,
        n_renamed=10,
        n_ext_changed=10,
        top_new_ext_count=10,
        n_entropy_jump=20,
        dir_spread=5,
        canary_hit=False,
        window_start=0.0,
        window_end=10.0,
    )
    base.update(kwargs)
    return Features(**base)


def _assessment(
    score: float,
    level: str,
    *,
    families_active: int = 2,
    canary_hit: bool = False,
) -> Assessment:
    return Assessment(
        score=score,
        level=level,
        indicators=[
            Indicator("x", "volume", score, 1.0, 10, 10, f"score {score}"),
        ],
        canary_hit=canary_hit,
        families_active=families_active,
    )


def test_debounce_one_alert_across_continuous_attack(cfg) -> None:
    mgr = AlertManager(cfg)
    feats = _feats()
    alerts = []
    t0 = 100.0
    for i in range(30):
        a = mgr.process(_assessment(75.0, "HIGH"), feats, t0 + i)
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert alerts[0].level == "HIGH"


def test_rearm_after_quiet_period(cfg) -> None:
    mgr = AlertManager(cfg)
    feats = _feats()
    t0 = 200.0
    first = mgr.process(_assessment(70.0, "HIGH"), feats, t0)
    assert first is not None

    # Stay below threshold for rearm_quiet_seconds (15)
    quiet = float(cfg["alert"]["rearm_quiet_seconds"])
    for i in range(int(quiet) + 2):
        none = mgr.process(_assessment(10.0, "LOW", families_active=0), feats, t0 + 1 + i)
        assert none is None

    second = mgr.process(_assessment(70.0, "HIGH"), feats, t0 + 1 + quiet + 3)
    assert second is not None


def test_escalation_produces_second_alert(cfg) -> None:
    mgr = AlertManager(cfg)
    feats = _feats()
    t0 = 300.0
    first = mgr.process(_assessment(70.0, "HIGH"), feats, t0)
    assert first is not None
    # Same level → debounced
    assert mgr.process(_assessment(72.0, "HIGH"), feats, t0 + 1) is None
    # Escalate to CRITICAL → second alert
    second = mgr.process(_assessment(90.0, "CRITICAL"), feats, t0 + 2)
    assert second is not None
    assert second.level == "CRITICAL"
