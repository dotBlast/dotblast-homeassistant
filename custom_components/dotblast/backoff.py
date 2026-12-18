import random

from .repairs import RETRY_5_MIN

BACKOFF_CAP_S = 60
PLAN_RETRY_S = 300
PLAN_RETRY_JITTER_S = 30


def backoff_seconds(attempt: int, rng: random.Random | None = None) -> float:
    if attempt < 0:
        attempt = 0
    choose = rng.random if rng is not None else random.random
    base = min(BACKOFF_CAP_S, 2**attempt)
    delay = base * (0.5 + 0.5 * choose())
    return min(BACKOFF_CAP_S, delay)


def reconnect_delay(
    reason: str | None, attempt: int, rng: random.Random | None = None
) -> float:
    if reason in RETRY_5_MIN:
        choose = rng.random if rng is not None else random.random
        return PLAN_RETRY_S + PLAN_RETRY_JITTER_S * (2 * choose() - 1)
    return backoff_seconds(attempt, rng)
