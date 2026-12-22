
from collections import defaultdict, deque
from datetime import timedelta

from backend.scoring import make_reason


# Экспериментальные пороги обнаружения
SPRAY_WINDOW_MINUTES = 30
SPRAY_MIN_USERS = 8

SLOW_WINDOW_HOURS = 24
SLOW_MIN_FAILURES = 6
SLOW_MIN_DURATION_HOURS = 3


class AttackDetector:

    def __init__(self):
        self.ip_failures = defaultdict(deque)
        self.user_failures = defaultdict(deque)

    def check(self, log, timestamp):
        reasons = []
        related_ids = set()

        ip = log["ip_address"]
        user_id = log["user_id"]

        success = log["result"] == "success"

        ip_attempts = self.ip_failures[ip]
        user_attempts = self.user_failures[(user_id, ip)]

        spray_window = timedelta(
            minutes=SPRAY_WINDOW_MINUTES
        )

        slow_window = timedelta(
            hours=SLOW_WINDOW_HOURS
        )

        # Очищаем устаревшие попытки
        while (
            ip_attempts
            and ip_attempts[0][0] < timestamp - spray_window
        ):
            ip_attempts.popleft()

        while (
            user_attempts
            and user_attempts[0][0] < timestamp - slow_window
        ):
            user_attempts.popleft()

        if not success:
            ip_attempts.append((
                timestamp,
                user_id,
                log["id"]
            ))

            user_attempts.append((
                timestamp,
                log["id"]
            ))

        # 1. Подозрение на Password Spraying
        unique_users = {
            item[1] for item in ip_attempts
        }

        if len(unique_users) >= SPRAY_MIN_USERS:
            reasons.append(
                make_reason(
                    "password_spraying",
                    f"{len(unique_users)} разных аккаунтов, "
                    f"{len(ip_attempts)} ошибок "
                    f"за {SPRAY_WINDOW_MINUTES} минут "
                    f"с IP {ip}"
                )
            )

            related_ids.update(
                item[2] for item in ip_attempts
            )

        # 2. Медленный перебор
        if len(user_attempts) >= SLOW_MIN_FAILURES:

            duration = (
                user_attempts[-1][0]
                - user_attempts[0][0]
            )

            if duration >= timedelta(
                hours=SLOW_MIN_DURATION_HOURS
            ):
                reasons.append({
                    "rule_id": "slow_brute_force",
                    "name": "Подозрение на медленный перебор",
                    "points": 55,
                    "details": (
                        f"{len(user_attempts)} ошибок "
                        f"за {duration.total_seconds() / 3600:.1f} ч."
                    ),
                    "mitre": "T1110.001"
                })

                related_ids.update(
                    item[1] for item in user_attempts
                )

        if success:
            user_attempts.clear()

        return reasons, related_ids


if __name__ == "__main__":
    from datetime import datetime, timezone

    start = datetime.now(timezone.utc)

    # Тест распыления паролей
    detector = AttackDetector()

    for i in range(10):
        reasons, ids = detector.check(
            {
                "id": i + 1,
                "user_id": i + 1,
                "ip_address": "192.0.2.10",
                "result": "fail"
            },
            start + timedelta(minutes=i)
        )

    print("Тест Password Spraying:")
    print(reasons)

    assert any(
        r["rule_id"] == "password_spraying"
        for r in reasons
    )

    # Тест медленного перебора
    detector = AttackDetector()

    for i in range(7):
        reasons, ids = detector.check(
            {
                "id": i + 1,
                "user_id": 1,
                "ip_address": "192.0.2.20",
                "result": "fail"
            },
            start + timedelta(minutes=i * 50)
        )

    print("\nТест медленного перебора:")
    print(reasons)

    assert any(
        r["rule_id"] == "slow_brute_force"
        for r in reasons
    )

    # Проверка обычной ошибки входа
    detector = AttackDetector()

    reasons, ids = detector.check(
        {
            "id": 1,
            "user_id": 1,
            "ip_address": "10.30.1.16",
            "result": "fail"
        },
        start
    )

    assert not reasons

    print("\nВсе три теста пройдены!")
