"""Unit tests for SlidingWindow feature extraction (synthetic timestamps)."""

from __future__ import annotations

from safevault.features import SlidingWindow


def test_window_pruning_drops_old_events(cfg, make_event) -> None:
    window = SlidingWindow(cfg)
    t0 = 1_000_000.0
    window.add(make_event(t0, "modified", r"C:\t\a.txt", entropy=4.0))
    window.add(make_event(t0 + 1.0, "modified", r"C:\t\b.txt", entropy=4.0))
    # prune keeps events with ts == cutoff (uses ts < now - window_seconds)
    window.prune(t0 + 11.0 + 0.001)
    feats = window.compute(t0 + 11.0 + 0.001)
    assert feats.n_events == 0


def test_canary_events_do_not_inflate_volume(cfg, make_event) -> None:
    window = SlidingWindow(cfg)
    t0 = 2_000_000.0
    window.add(
        make_event(
            t0,
            "modified",
            r"C:\t\canary.xlsx",
            entropy=4.0,
            is_canary=True,
        )
    )
    window.add(
        make_event(t0 + 0.1, "modified", r"C:\t\real.txt", entropy=4.0, is_canary=False)
    )
    feats = window.compute(t0 + 0.2)
    assert feats.canary_hit is True
    assert feats.n_events == 1
    assert feats.n_modified == 1
    assert feats.unique_files == 1
