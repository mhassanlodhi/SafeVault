"""Multi-signal explainable risk scoring."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from safevault.features import Features

logger = logging.getLogger(__name__)


@dataclass
class Indicator:
    name: str
    family: str
    raw: float
    normalized: float
    weight: float
    points: float
    reason: str


@dataclass
class Assessment:
    score: float
    level: str
    indicators: list[Indicator] = field(default_factory=list)
    canary_hit: bool = False
    families_active: int = 0


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


class Detector:
    """Score a Features snapshot into an Assessment with human-readable reasons."""

    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.indicators_cfg = cfg["indicators"]
        self.baseline_eps = float(cfg.get("baseline", {}).get("events_per_sec", 0.5))
        self.bonus = cfg.get("bonus", {})
        self.levels = cfg["levels"]
        self.canary_floor = float(cfg.get("canary", {}).get("floor", 70))
        self.alert_family_min = float(cfg.get("alert", {}).get("family_min_norm", 0.3))

    def _norm(self, name: str, x: float) -> tuple[float, float, float]:
        spec = self.indicators_cfg[name]
        lo = float(spec["lo"])
        hi = float(spec["hi"])
        weight = float(spec["weight"])
        if hi <= lo:
            f = 0.0
        else:
            f = _clamp01((x - lo) / (hi - lo))
        return f, weight, weight * f

    def _level_for(self, score: float) -> str:
        if score >= float(self.levels["critical"]):
            return "CRITICAL"
        if score >= float(self.levels["high"]):
            return "HIGH"
        if score >= float(self.levels["medium"]):
            return "MEDIUM"
        return "LOW"

    def score(self, features: Features) -> Assessment:
        indicators: list[Indicator] = []
        family_max: dict[str, float] = {
            "entropy": 0.0,
            "volume": 0.0,
            "rename": 0.0,
            "delete": 0.0,
        }

        def emit(
            name: str,
            family: str,
            raw: float,
            reason: str,
            *,
            count_family: bool = True,
        ) -> None:
            f, weight, points = self._norm(name, raw)
            if count_family and family in family_max:
                family_max[family] = max(family_max[family], f)
            if points > 0:
                indicators.append(
                    Indicator(name, family, raw, f, weight, points, reason)
                )

        n_ej = features.n_entropy_jump
        _, _, pts = self._norm("entropy_jump", float(n_ej))
        emit(
            "entropy_jump",
            "entropy",
            float(n_ej),
            f"Entropy jump on {n_ej} files (+{pts:.1f} pts)",
        )

        rate = features.events_per_sec
        _, _, pts = self._norm("event_rate", rate)
        emit(
            "event_rate",
            "volume",
            rate,
            f"High event rate {rate:.1f}/s (+{pts:.1f} pts)",
        )

        uf = features.unique_files
        _, _, pts = self._norm("unique_files", float(uf))
        emit(
            "unique_files",
            "volume",
            float(uf),
            f"{uf} unique files touched (+{pts:.1f} pts)",
        )

        baseline_dev = rate / self.baseline_eps if self.baseline_eps > 0 else rate
        _, _, pts = self._norm("baseline_deviation", baseline_dev)
        emit(
            "baseline_deviation",
            "volume",
            baseline_dev,
            f"Activity {baseline_dev:.1f}x above baseline (+{pts:.1f} pts)",
        )

        active_types = sum(
            1
            for n in (
                features.n_created,
                features.n_modified,
                features.n_deleted,
                features.n_renamed,
            )
            if n > 0
        )
        op_mix = active_types / 4.0
        _, _, pts = self._norm("op_mix", op_mix)
        emit(
            "op_mix",
            "volume",
            op_mix,
            f"Mixed operations ({active_types}/4 types) (+{pts:.1f} pts)",
            count_family=False,
        )

        ds = features.dir_spread
        _, _, pts = self._norm("dir_spread", float(ds))
        emit(
            "dir_spread",
            "volume",
            float(ds),
            f"Activity across {ds} directories (+{pts:.1f} pts)",
            count_family=False,
        )

        n_ext = features.n_ext_changed
        _, _, pts = self._norm("ext_change_renames", float(n_ext))
        emit(
            "ext_change_renames",
            "rename",
            float(n_ext),
            f"Extension-changing renames on {n_ext} files (+{pts:.1f} pts)",
        )

        n_del = features.n_deleted
        _, _, pts = self._norm("deletes", float(n_del))
        emit(
            "deletes",
            "delete",
            float(n_del),
            f"{n_del} deletes in window (+{pts:.1f} pts)",
        )

        total = sum(ind.points for ind in indicators)

        bonus_min = float(self.bonus.get("family_min_norm", 0.5))
        bonus_req = int(self.bonus.get("families_required", 3))
        bonus_pts = float(self.bonus.get("points", 10))
        strong_families = sum(1 for f in family_max.values() if f >= bonus_min)
        if strong_families >= bonus_req:
            total += bonus_pts
            indicators.append(
                Indicator(
                    "family_bonus",
                    "bonus",
                    float(strong_families),
                    1.0,
                    bonus_pts,
                    bonus_pts,
                    f"Multi-family activity bonus ({strong_families} families) (+{bonus_pts:.1f} pts)",
                )
            )

        score = min(100.0, total)
        canary_hit = bool(features.canary_hit)
        if canary_hit:
            before = score
            score = max(score, self.canary_floor)
            # Always list canary with points > 0
            points = max(score - before, 0.01)
            indicators.append(
                Indicator(
                    "canary_touched",
                    "canary",
                    1.0,
                    1.0,
                    self.canary_floor,
                    points,
                    "Canary touched - decoy file was modified, renamed, or deleted",
                )
            )

        indicators = [i for i in indicators if i.points > 0]
        indicators.sort(key=lambda i: i.points, reverse=True)

        families_active = sum(1 for f in family_max.values() if f >= self.alert_family_min)

        return Assessment(
            score=score,
            level=self._level_for(score),
            indicators=indicators,
            canary_hit=canary_hit,
            families_active=families_active,
        )
