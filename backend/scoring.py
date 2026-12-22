
from dataclasses import dataclass


MEDIUM_THRESHOLD = 35
HIGH_THRESHOLD = 60

WINDOW_MINUTES = 5
IDLE_DAYS = 7
MIN_PROFILE_LOGINS = 8

ALGORITHM_VERSION = "2.3.0"


@dataclass(frozen=True)
class Rule:
    name: str
    points: int
    mitre: str | None = None


RULES = {
    "unusual_time": Rule(
        "Необычное время входа",
        25
    ),

    "new_subnet": Rule(
        "Новая подсеть",
        25
    ),

    "new_device": Rule(
        "Новый тип устройства",
        15
    ),

    "inactive_account": Rule(
        "Длительное отсутствие активности",
        20
    ),

    "success_after_failures": Rule(
        "Успешный вход после серии ошибок",
        35,
        "T1110.001"
    ),

    "disabled_account": Rule(
        "Успешный вход после отключения доступа",
        90
    ),

    "disabled_account_attempt": Rule(
        "Попытка входа после отключения доступа",
        35
    ),

    "password_spraying": Rule(
        "Подозрение на массовый перебор аккаунтов",
        70,
        "T1110.003"
    ),

    "slow_brute_force": Rule(
        "Подозрение на медленный перебор",
        55,
        "T1110.001"
    )
}


def brute_force_points(attempts):
    if attempts >= 50:
        return 85

    if attempts >= 20:
        return 65

    if attempts >= 10:
        return 45

    if attempts >= 5:
        return 30

    return 0


def get_risk_level(score):
    if score >= HIGH_THRESHOLD:
        return "high"

    if score >= MEDIUM_THRESHOLD:
        return "medium"

    return "low"


def make_reason(rule_id, details=""):
    rule = RULES[rule_id]

    return {
        "rule_id": rule_id,
        "name": rule.name,
        "points": rule.points,
        "details": details,
        "mitre": rule.mitre
    }


def calculate_score(reasons):
    unique = {}

    for reason in reasons:
        key = reason["rule_id"]

        if (
            key not in unique
            or reason["points"] > unique[key]["points"]
        ):
            unique[key] = reason

    score = sum(
        reason["points"]
        for reason in unique.values()
    )

    score = min(100, max(0, score))

    return {
        "risk_score": score,
        "risk_level": get_risk_level(score),
        "reasons": list(unique.values())
    }


if __name__ == "__main__":
    print("Версия алгоритма:", ALGORITHM_VERSION)

    for rule_id in RULES:
        result = calculate_score([
            make_reason(rule_id)
        ])

        print(
            f"{rule_id}: "
            f"{result['risk_score']}, "
            f"{result['risk_level']}"
        )

    print("\nДинамический скоринг:")

    for attempts in [2, 5, 10, 20, 50, 100]:
        print(
            f"Попыток: {attempts}, "
            f"Баллы: {brute_force_points(attempts)}"
        )
