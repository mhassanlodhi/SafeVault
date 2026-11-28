"""Alert generation with episode debounce and escalation."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from safevault.detector import Assessment
from safevault.features import Features

logger = logging.getLogger(__name__)

_LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


@dataclass
class Alert:
    ts: float
    level: str
    score: float
    files_affected: int
    events_affected: int
    window_start: float
    window_end: float
    reasons: list[str] = field(default_factory=list)
    canary_hit: bool = False

    def to_text(self) -> str:
        """Multi-line human-readable summary."""
        lines = [
            "=== SafeVault ALERT ===",
            f"Severity : {self.level}",
            f"Score    : {self.score:.1f}/100",
            f"Files    : {self.files_affected}",
            f"Events   : {self.events_affected}",
            f"Window   : {self.window_start:.3f} .. {self.window_end:.3f}",
            f"Canary   : {'YES' if self.canary_hit else 'no'}",
            "Reasons  :",
        ]
        if self.reasons:
            for r in self.reasons:
                lines.append(f"  - {r}")
        else:
            lines.append("  - (none)")
        lines.append("=======================")
        return "\n".join(lines)


class AlertManager:
    """Raise alerts when score/family gates pass; debounce per episode."""

    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        alert = cfg.get("alert", {})
        self.threshold = float(alert.get("threshold", 60))
        self.min_families = int(alert.get("min_families", 2))
        self.rearm_quiet_seconds = float(alert.get("rearm_quiet_seconds", 15))
        self._in_episode = False
        self._episode_level = "LOW"
        self._episode_canary = False
        self._below_since: float | None = None

    def process(
        self,
        assessment: Assessment,
        features: Features,
        now: float,
    ) -> Alert | None:
        gated = assessment.score >= self.threshold and (
            assessment.families_active >= self.min_families or assessment.canary_hit
        )

        if not gated:
            if self._in_episode:
                if self._below_since is None:
                    self._below_since = now
                elif (now - self._below_since) >= self.rearm_quiet_seconds:
                    self._in_episode = False
                    self._episode_level = "LOW"
                    self._episode_canary = False
                    self._below_since = None
                    logger.info("Alert episode re-armed after quiet period")
            else:
                self._below_since = None
            return None

        self._below_since = None
        level = assessment.level
        escalate = (
            self._in_episode
            and _LEVEL_RANK.get(level, 0) > _LEVEL_RANK.get(self._episode_level, 0)
        )
        # A newly observed canary hit always raises (even mid-episode / same level)
        new_canary = assessment.canary_hit and not self._episode_canary

        if self._in_episode and not escalate and not new_canary:
            return None

        self._in_episode = True
        self._episode_level = level
        if assessment.canary_hit:
            self._episode_canary = True

        reasons = [ind.reason for ind in assessment.indicators]
        alert = Alert(
            ts=now,
            level=level,
            score=assessment.score,
            files_affected=features.unique_files,
            events_affected=features.n_events,
            window_start=features.window_start,
            window_end=features.window_end,
            reasons=reasons,
            canary_hit=assessment.canary_hit,
        )
        logger.warning("Alert raised: %s score=%.1f", level, assessment.score)
        return alert
