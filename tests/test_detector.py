"""Unit tests for Detector scoring and alert gating (synthetic Event feeds).

No sleeping: events carry synthetic timestamps and are fed to SlidingWindow
and Detector directly.
"""

from __future__ import annotations

from safevault.alerts import AlertManager
from safevault.detector import Assessment, Detector
from safevault.features import SlidingWindow


def _score_window(cfg, events, now: float):
    window = SlidingWindow(cfg)
    for ev in events:
        window.add(ev)
    window.prune(now)
    feats = window.compute(now)
    assessment = Detector(cfg).score(feats)
    alert = AlertManager(cfg).process(assessment, feats, now)
    return feats, assessment, alert


def test_three_normal_edits_low(cfg, make_event) -> None:
    t0 = 3_000_000.0
    events = [
        make_event(t0 + i * 0.5, "modified", rf"C:\t\doc_{i}.txt", entropy=4.2, entropy_prev=4.0)
        for i in range(3)
    ]
    feats, assessment, alert = _score_window(cfg, events, t0 + 2.0)
    assert assessment.level == "LOW"
    assert assessment.score < 30
    assert alert is None


def test_ransomware_burst_critical(cfg, make_event) -> None:
    """120 modified + renamed-to-.locked with entropy 7.9 inside 10 s."""
    t0 = 4_000_000.0
    events = []
    for i in range(120):
        ts = t0 + (i / 120.0) * 9.0
        src = rf"C:\t\docs\file_{i:03d}.txt"
        dst = src + ".locked"
        events.append(
            make_event(
                ts,
                "modified",
                src,
                entropy=7.9,
                entropy_prev=3.5,
                size=200,
            )
        )
        events.append(
            make_event(
                ts + 0.001,
                "renamed",
                src,
                new_path=dst,
                new_ext=".locked",
                entropy=7.9,
                entropy_prev=3.5,
                size=200,
            )
        )
    now = t0 + 9.5
    feats, assessment, alert = _score_window(cfg, events, now)
    assert assessment.score >= 85
    assert assessment.level == "CRITICAL"
    reason_blob = " ".join(i.reason.lower() for i in assessment.indicators)
    assert "entropy" in reason_blob
    assert "rename" in reason_blob or "extension" in reason_blob
    assert alert is not None
    assert alert.level == "CRITICAL"


def test_bulk_copy_low_entropy_no_alert(cfg, make_event) -> None:
    """200 created low-entropy files (bulk copy) -> score < 60, no alert."""
    t0 = 5_000_000.0
    events = [
        make_event(
            t0 + i * 0.01,
            "created",
            rf"C:\t\bulk\file_{i:03d}.txt",
            entropy=4.0,
            entropy_prev=None,
            size=80,
        )
        for i in range(200)
    ]
    feats, assessment, alert = _score_window(cfg, events, t0 + 3.0)
    assert assessment.score < 60
    assert alert is None


def test_unzip_like_compressed_high_entropy_no_alert(cfg, make_event) -> None:
    """Burst of compressed-extension creates with high entropy -> no entropy jump."""
    t0 = 6_000_000.0
    events = [
        make_event(
            t0 + i * 0.02,
            "created",
            rf"C:\t\extract\blob_{i:03d}.zip",
            entropy=7.9,
            entropy_prev=None,
            size=500,
        )
        for i in range(80)
    ]
    feats, assessment, alert = _score_window(cfg, events, t0 + 2.5)
    assert feats.n_entropy_jump == 0
    assert alert is None


def test_forty_deletes_only_no_alert_without_canary(cfg, make_event) -> None:
    """Documented alert rule: < 2 families => no alert unless a canary hit."""
    t0 = 7_000_000.0
    events = [
        make_event(t0 + i * 0.05, "deleted", rf"C:\t\gone_{i:02d}.txt", size=None)
        for i in range(40)
    ]
    feats, assessment, alert = _score_window(cfg, events, t0 + 3.0)
    assert assessment.canary_hit is False
    assert alert is None

    # Explicit gate check: high score + 1 family + no canary → no alert
    mgr = AlertManager(cfg)
    gated_out = mgr.process(
        Assessment(
            score=80.0,
            level="HIGH",
            indicators=[],
            canary_hit=False,
            families_active=1,
        ),
        feats,
        t0 + 4.0,
    )
    assert gated_out is None
    # Same score with canary → alert
    gated_in = mgr.process(
        Assessment(
            score=80.0,
            level="HIGH",
            indicators=[],
            canary_hit=True,
            families_active=1,
        ),
        feats,
        t0 + 5.0,
    )
    assert gated_in is not None


def test_canary_alone_alerts(cfg, make_event) -> None:
    t0 = 8_000_000.0
    events = [
        make_event(
            t0,
            "modified",
            r"C:\t\Budget_Backup.xlsx",
            entropy=4.0,
            is_canary=True,
        )
    ]
    feats, assessment, alert = _score_window(cfg, events, t0 + 0.5)
    assert assessment.score >= 70
    assert assessment.canary_hit is True
    assert alert is not None
    assert alert.canary_hit is True


def test_boundary_levels(cfg) -> None:
    det = Detector(cfg)
    assert det._level_for(29) == "LOW"
    assert det._level_for(30) == "MEDIUM"
    assert det._level_for(59) == "MEDIUM"
    assert det._level_for(60) == "HIGH"
    assert det._level_for(84) == "HIGH"
    assert det._level_for(85) == "CRITICAL"


def test_canary_does_not_inflate_volume_counts(cfg, make_event) -> None:
    """Canary events must not count toward volume features used by Detector."""
    t0 = 9_000_000.0
    window = SlidingWindow(cfg)
    for i in range(5):
        window.add(
            make_event(
                t0 + i * 0.1,
                "modified",
                rf"C:\t\canary_{i}.xlsx",
                entropy=4.0,
                is_canary=True,
            )
        )
    feats = window.compute(t0 + 1.0)
    assert feats.n_events == 0
    assert feats.unique_files == 0
    assert feats.canary_hit is True
    assessment = Detector(cfg).score(feats)
    assert assessment.canary_hit is True
    assert assessment.score >= 70
