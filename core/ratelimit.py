"""Adaptive rate-limit cooldown helpers for Proton API certificate requests."""

from __future__ import annotations

import math
from typing import Any

COOLDOWN_AUTO_START = 5.0
COOLDOWN_REVOKE_START = 3.0
COOLDOWN_STEPS = (10.0, 30.0, 60.0, 120.0, 180.0, 300.0)
COOLDOWN_RECOVER_AFTER = 10
COOLDOWN_GIVE_UP_AFTER = 3


class AdaptiveCooldown:
    """Adaptive delay that starts fast and backs off exponentially on HTTP 429."""

    def __init__(self, base_seconds: float = COOLDOWN_AUTO_START) -> None:
        self.base = max(0.0, float(base_seconds))
        self.steps = [self.base] + [step for step in COOLDOWN_STEPS if step > self.base]
        self.level = 0
        self.streak = 0
        self.top_hits = 0
        self._retry_override: float = 0.0

    @property
    def seconds(self) -> float:
        return self.steps[self.level]

    @property
    def next_wait_seconds(self) -> float:
        return max(self.seconds, self._retry_override)

    def rate_limited(self, retry_after: float | None = None) -> bool:
        """Advance backoff level after HTTP 429. Returns False when max retries exhausted."""
        self.streak = 0
        if self.level < len(self.steps) - 1:
            self.level += 1
        else:
            self.top_hits += 1
            if self.top_hits >= COOLDOWN_GIVE_UP_AFTER:
                return False

        self._retry_override = 0.0
        if retry_after and retry_after > 0:
            while self.seconds < retry_after and self.level < len(self.steps) - 1:
                self.level += 1
            if retry_after > self.seconds:
                self._retry_override = min(3600.0, float(retry_after))
        return True

    def succeeded(self) -> bool:
        """Record a non-429 response; steps down one level after a clean streak."""
        self.top_hits = 0
        self._retry_override = 0.0
        self.streak += 1
        if self.level > 0 and self.streak >= COOLDOWN_RECOVER_AFTER:
            self.level -= 1
            self.streak = 0
            return True
        return False

    def raise_to(self, seconds: Any) -> None:
        """Ensure wait time is at least ``seconds`` (e.g. carried over on resume)."""
        try:
            target = float(seconds or 0.0)
        except (TypeError, ValueError):
            return
        while self.seconds < target and self.level < len(self.steps) - 1:
            self.level += 1
        if target > self.seconds:
            self._retry_override = min(3600.0, target)


def parse_cooldown_seconds(spec: Any, default_seconds: float = COOLDOWN_AUTO_START) -> float:
    """Parse ``'auto'`` or numeric minutes into starting delay seconds."""
    if spec is None:
        return default_seconds
    if isinstance(spec, bool):
        raise ValueError("Invalid cooldown value.")
    if isinstance(spec, (int, float)):
        minutes = float(spec)
    else:
        text = str(spec).strip().lower()
        if not text or text == "auto":
            return default_seconds
        try:
            minutes = float(text)
        except ValueError as exc:
            raise ValueError("Cooldown must be 'auto' or a non-negative number of minutes.") from exc
    if not math.isfinite(minutes * 60) or minutes < 0:
        raise ValueError("Cooldown must be a finite, non-negative number.")
    return minutes * 60.0


def retry_after_seconds(error: Exception) -> float:
    """Extract numeric ``Retry-After`` seconds from a ProtonAPIError if exposed."""
    try:
        headers = getattr(error, "http_headers", None) or getattr(error, "headers", None) or {}
        for name, value in dict(headers).items():
            if str(name).lower() == "retry-after":
                return min(3600.0, max(0.0, float(value)))
    except Exception:
        pass
    return 0.0
