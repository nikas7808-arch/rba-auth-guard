
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from backend.scoring import (
    make_reason, slow_brute_force_points, WINDOW_MINUTES
)

SPRAY_WINDOW_MINUTES = 30
SPRAY_MIN_USERS = 8
SPRAY_FAILURE_RATIO = 0.6
SPRAY_ACTIVE_HOURS = 2

SLOW_WINDOW_HOURS = 24
SLOW_MIN_FAILURES = 6
SLOW_MIN_DURATION_HOURS = 3


class AttackDetector:
    def __init__(self, dynamic=False):
        self.dynamic = dynamic
        self.ip_attempts = defaultdict(deque)
        self.user_failures = defaultdict(deque)
        self.active_sprays = {}
        self.last_slow = {}

    def check(self, log, timestamp):
        reasons = []
        related_ids = set()

        ip = log["ip_address"]
        user_id = log["user_id"]
        success = log["result"] == "success"

        ip_attempts = self.ip_attempts[ip]
        spray_window = timedelta(minutes=SPRAY_WINDOW_MINUTES)

        while ip_attempts and ip_attempts[0][0] < timestamp - spray_window:
            ip_attempts.popleft()

        if not success or self.dynamic:
            ip_attempts.append((timestamp, user_id, log["id"], success))

        # Распыление пароля
        failed = [item for item in ip_attempts if not item[3]]
        unique_users = {item[1] for item in failed}

        ratio = len(failed) / len(ip_attempts) if ip_attempts else 0

        spraying = (
            len(unique_users) >= SPRAY_MIN_USERS
            and (not self.dynamic or ratio > SPRAY_FAILURE_RATIO)
        )

        if spraying:
            ids = {item[2] for item in failed}

            if self.dynamic:
                self.active_sprays[ip] = (timestamp, ids)

            if not success or not self.dynamic:
                details = (
                    f"{len(unique_users)} разных аккаунтов, "
                    f"{len(failed)} ошибок за {SPRAY_WINDOW_MINUTES} "
                    f"минут с IP {ip}"
                )
                reasons.append(make_reason("password_spraying", details))
                related_ids.update(ids)

        # Успешный вход с адреса недавнего распыления
        if self.dynamic and success and ip in self.active_sprays:
            detected_at, ids = self.active_sprays[ip]

            if timestamp - detected_at <= timedelta(hours=SPRAY_ACTIVE_HOURS):
                reasons.append(make_reason(
                    "spray_success",
                    f"Успешный вход с адреса {ip}, связанного с распылением"
                ))
                related_ids.update(ids)
            else:
                self.active_sprays.pop(ip)

        # Медленный перебор, включая попытки с разных IP
        key = user_id if self.dynamic else (user_id, ip)
        attempts = self.user_failures[key]
        slow_window = timedelta(hours=SLOW_WINDOW_HOURS)

        while attempts and attempts[0][0] < timestamp - slow_window:
            attempts.popleft()

        if not success:
            attempts.append((timestamp, log["id"], ip))

        if len(attempts) >= SLOW_MIN_FAILURES:
            duration = attempts[-1][0] - attempts[0][0]

            fast_count = sum(
                row[2] == ip
                and timestamp - row[0] <= timedelta(minutes=WINDOW_MINUTES)
                for row in attempts
            )

            previous = self.last_slow.get(user_id)

            eligible = not self.dynamic or (
                not success
                and fast_count < 5
                and (previous is None or timestamp - previous >= slow_window)
            )

            if eligible and duration >= timedelta(hours=SLOW_MIN_DURATION_HOURS):
                details = (
                    f"{len(attempts)} ошибок за "
                    f"{duration.total_seconds() / 3600:.1f} ч."
                )

                if self.dynamic:
                    details += f", IP-адресов: {len({row[2] for row in attempts})}"
                    self.last_slow[user_id] = timestamp

                points = (
                    slow_brute_force_points(len(attempts))
                    if self.dynamic else None
                )

                reasons.append(make_reason(
                    "slow_brute_force", details, points
                ))
                related_ids.update(row[1] for row in attempts)

        if success and not self.dynamic:
            attempts.clear()

        return reasons, related_ids


def test_attack_patterns():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def check(detector, i, minute, user, ip, result="fail"):
        log = {
            "id": i,
            "user_id": user,
            "ip_address": ip,
            "result": result
        }
        reasons, ids = detector.check(
            log, start + timedelta(minutes=minute)
        )
        return {r["rule_id"] for r in reasons}, ids

    detector = AttackDetector(dynamic=True)

    for i in range(8):
        rules, ids = check(detector, i, i, i, "192.0.2.10")

    assert "password_spraying" in rules
    assert len(ids) == 8
    print("[OK] Распыление пароля")

    rules, _ = check(detector, 20, 40, 1, "192.0.2.10", "success")
    assert "spray_success" in rules
    print("[OK] Успешный вход с адреса распыления")

    rules, _ = check(detector, 21, 128, 1, "192.0.2.10", "success")
    assert "spray_success" not in rules
    print("[OK] Ограничение периода действия угрозы")

    detector = AttackDetector(dynamic=True)

    for i in range(12):
        check(detector, i, i, i, "10.20.1.10", "success")

    for i in range(8):
        rules, _ = check(detector, 12 + i, 12 + i, i, "10.20.1.10")
        assert "password_spraying" not in rules

    print("[OK] Учёт доли неудачных входов")

    detector = AttackDetector(dynamic=True)

    for i in range(6):
        rules, ids = check(detector, i, i * 40, 1, f"192.0.2.{i + 1}")

    assert "slow_brute_force" in rules
    assert len(ids) == 6
    print("[OK] Медленный перебор с разных IP")

    detector = AttackDetector(dynamic=True)
    rules, _ = check(detector, 1, 0, 1, "10.20.1.10")
    assert not rules
    print("[OK] Одиночная ошибка не считается атакой")

    print("\nВсе тесты обнаружения атак пройдены!")


if __name__ == "__main__":
    test_attack_patterns()
