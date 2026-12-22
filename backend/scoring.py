
from dataclasses import dataclass
from math import floor

MEDIUM_THRESHOLD = 35
HIGH_THRESHOLD = 60
WINDOW_MINUTES = 5
IDLE_DAYS = 7
MIN_PROFILE_LOGINS = 8

ALGORITHM_VERSION = "2.3.0"
NEXT_ALGORITHM_VERSION = "3.0.0"

ACCUM_WINDOW_HOURS = 24
ACCUM_FACTOR = 0.2
ACCUM_MAX = 20


@dataclass(frozen=True)
class Rule:
    name: str
    points: int
    mitre: str | None = None


RULES = {
    "unusual_time": Rule("Необычное время входа", 25),
    "new_subnet": Rule("Новая подсеть", 25),
    "external_ip": Rule("Адрес вне сетей предприятия", 10),
    "new_device": Rule("Новый тип устройства", 15),
    "inactive_account": Rule("Длительное отсутствие активности", 20),
    "brute_force": Rule("Серия неудачных попыток", 30, "T1110.001"),
    "success_after_failures": Rule("Успешный вход после серии ошибок", 35, "T1110.001"),
    "disabled_account": Rule("Успешный вход после отключения доступа", 90),
    "disabled_account_attempt": Rule("Попытка входа после отключения доступа", 35),
    "password_spraying": Rule("Подозрение на массовый перебор аккаунтов", 70, "T1110.003"),
    "spray_success": Rule("Успешный вход с адреса распыления", 45, "T1110.003"),
    "slow_brute_force": Rule("Подозрение на медленный перебор", 55, "T1110.001")
}

BRUTE_TIERS = [(50, 85), (20, 65), (10, 45), (5, 30)]

CORRELATION_GROUPS = [
    ({"new_subnet", "external_ip"}, 0.5),
    ({"brute_force", "slow_brute_force"}, 0.25)
]


def round_points(value):
    return floor(value + 0.5)


def brute_force_points(attempts):
    return next(
        (points for count, points in BRUTE_TIERS if attempts >= count),
        0
    )


def idle_points(days):
    if days < IDLE_DAYS:
        return 0
    base = RULES["inactive_account"].points
    return round_points(base * 1.2) if days >= IDLE_DAYS * 2 else base


def slow_brute_force_points(attempts):
    base = RULES["slow_brute_force"].points
    return base + (20 if attempts >= 50 else 10 if attempts >= 20 else 0)


def get_risk_level(score):
    if score >= HIGH_THRESHOLD:
        return "high"
    if score >= MEDIUM_THRESHOLD:
        return "medium"
    return "low"


def make_reason(rule_id, details="", points=None):
    rule = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "name": rule.name,
        "points": rule.points if points is None else points,
        "details": details,
        "mitre": rule.mitre
    }


def apply_correlation(reasons):
    for reason in reasons:
        reason["raw_points"] = reason["points"]

    for keys, factor in CORRELATION_GROUPS:
        group = sorted(
            (r for r in reasons if r["rule_id"] in keys),
            key=lambda r: r["raw_points"],
            reverse=True
        )

        for reason in group[1:]:
            reason["points"] = round_points(reason["raw_points"] * factor)

    for reason in reasons:
        reason["adjustment"] = reason["points"] - reason["raw_points"]

    return reasons


def get_impact_level(access_level, source):
    if source in ("verified", "synthetic") and access_level in (1, 2, 3, 4):
        return access_level
    return None


def get_priority_level(risk_level, impact_level):
    if risk_level == "medium" and impact_level in (3, 4):
        return "high"
    return risk_level


def calculate_score(reasons, *, dynamic=False, prior_scores=(),
                    access_level=None, access_level_source="unknown"):
    unique = {}

    for reason in reasons:
        key = reason["rule_id"]
        if key not in unique or reason["points"] > unique[key]["points"]:
            unique[key] = dict(reason)

    reasons = list(unique.values())

    if dynamic:
        reasons = apply_correlation(reasons)

    base_score = sum(r["points"] for r in reasons)

    bonus = 0
    if dynamic and base_score > 0:
        bonus = min(
            ACCUM_MAX,
            round_points(sum(max(0, p) for p in prior_scores) * ACCUM_FACTOR)
        )

    score = min(100, max(0, base_score + bonus))
    level = get_risk_level(score)
    impact = get_impact_level(access_level, access_level_source)

    return {
        "risk_score": score,
        "risk_level": level,
        "base_score": base_score,
        "accum_bonus": bonus,
        "impact_level": impact,
        "priority_level": get_priority_level(level, impact),
        "reasons": reasons
    }


if __name__ == "__main__":
    reasons = [make_reason("new_subnet"), make_reason("external_ip")]

    assert calculate_score(reasons)["risk_score"] == 35
    assert calculate_score(reasons, dynamic=True)["risk_score"] == 30
    print("[OK] Корреляция сетевых признаков")

    reasons = [
        make_reason("brute_force", points=65),
        make_reason("slow_brute_force")
    ]
    assert calculate_score(reasons, dynamic=True)["risk_score"] == 79
    print("[OK] Корреляция правил перебора")

    result = calculate_score(
        [make_reason("unusual_time")],
        dynamic=True,
        prior_scores=[60, 50]
    )
    assert result["risk_score"] == 45
    assert result["accum_bonus"] == 20
    print("[OK] Накопление риска")

    assert calculate_score(
        [make_reason("disabled_account"), make_reason("new_subnet")]
    )["risk_score"] == 100
    print("[OK] Ограничение риска до 100")

    result = calculate_score(
        [make_reason("success_after_failures")],
        access_level=4,
        access_level_source="synthetic"
    )
    assert result["risk_score"] == 35
    assert result["priority_level"] == "high"
    assert get_impact_level(4, "unknown") is None
    print("[OK] Учёт критичности полномочий")

    assert brute_force_points(4) == 0
    assert brute_force_points(50) == 85
    assert idle_points(14) == 24
    assert slow_brute_force_points(50) == 75
    print("[OK] Динамические коэффициенты")

    print("\nВсе тесты скоринга пройдены!")
