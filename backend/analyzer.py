
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from backend.repository import get_auth_logs

from backend.profiles import (
    build_profiles,
    parse_time,
    get_subnet
)

from backend.scoring import (
    WINDOW_MINUTES,
    IDLE_DAYS,
    MIN_PROFILE_LOGINS,
    ALGORITHM_VERSION,
    brute_force_points,
    make_reason,
    calculate_score
)


def parse_disabled_at(value):
    if value is None or value == "":
        return None

    # Поддержка старого формата JavaScript
    if isinstance(value, (int, float)) or str(value).isdigit():
        timestamp = float(value)

        if timestamp > 100_000_000_000:
            timestamp /= 1000

        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        )

    result = datetime.fromisoformat(value)

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result


def analyze(logs):
    logs = sorted(
        logs,
        key=lambda row: (
            parse_time(row["timestamp"]),
            row["id"]
        )
    )

    profiles, learn_end = build_profiles(logs)

    incidents = []

    # Скользящие окна неудачных попыток
    failures = defaultdict(deque)

    # Последние зафиксированные успешные входы
    last_success = {}

    window = timedelta(minutes=WINDOW_MINUTES)

    for log in logs:
        timestamp = parse_time(log["timestamp"])
        user_id = log["user_id"]
        ip = log["ip_address"]

        success = log["result"] == "success"

        profile = profiles.get(user_id)

        reasons = []
        related_ids = {log["id"]}

        key = (user_id, ip)
        attempts = failures[key]

        # Удаляем попытки за пределами окна
        while attempts and attempts[0][0] < timestamp - window:
            attempts.popleft()

        if not success:
            attempts.append((timestamp, log["id"]))

        if timestamp < learn_end:
            if success:
                last_success[user_id] = timestamp

            attempts.clear()
            continue

        # 1. Проверка серии неудачных входов
        count = len(attempts)
        points = brute_force_points(count)

        if points > 0:
            reasons.append({
                "rule_id": "brute_force",
                "name": "Серия неудачных попыток",
                "points": points,
                "details": (
                    f"{count} ошибок за последние "
                    f"{WINDOW_MINUTES} минут"
                ),
                "mitre": "T1110.001"
            })

            related_ids.update(
                item[1] for item in attempts
            )

        # 2. Успех после серии ошибок
        if success and count >= 5:
            reasons.append(
                make_reason(
                    "success_after_failures",
                    f"Успешный вход после {count} ошибок"
                )
            )

        # 3. Сравнение с поведенческим профилем
        if profile and profile.total_logins >= MIN_PROFILE_LOGINS:

            if timestamp.hour not in profile.hours:
                reasons.append(
                    make_reason(
                        "unusual_time",
                        f"Вход в {timestamp.hour:02d}:00"
                    )
                )

            subnet = get_subnet(ip)

            if subnet not in profile.subnets:
                reasons.append(
                    make_reason("new_subnet", subnet)
                )

            if log["device_type"] not in profile.devices:
                reasons.append(
                    make_reason(
                        "new_device",
                        log["device_type"]
                    )
                )

        # 4. Длительное отсутствие активности
        previous = last_success.get(user_id)

        if success and previous is not None:
            gap = timestamp - previous

            if gap >= timedelta(days=IDLE_DAYS):
                reasons.append(
                    make_reason(
                        "inactive_account",
                        f"Без успешных входов: {gap.days} дней"
                    )
                )

        # 5. Проверка отключённой учётной записи
        disabled_at = parse_disabled_at(
            log["disabled_at"]
        )

        disabled = (
            disabled_at is not None
            and timestamp >= disabled_at
        )

        if success and disabled:
            reasons.append(
                make_reason(
                    "disabled_account",
                    f"Доступ отключён: {disabled_at}"
                )
            )

        # 6. Расчёт итогового риска
        assessment = calculate_score(reasons)

        if reasons:
            started_at = timestamp

            if points > 0:
                started_at = attempts[0][0]

            incidents.append({
                "user_id": user_id,
                "username": log["username"],
                "role": log["role"],
                "department": log["department"],
                "ip_address": ip,
                "device_type": log["device_type"],
                "success": success,
                "started_at": started_at.isoformat(),
                "detected_at": timestamp.isoformat(),
                "risk_score": assessment["risk_score"],
                "risk_level": assessment["risk_level"],
                "reasons": assessment["reasons"],
                "log_ids": sorted(related_ids),
                "algorithm_version": ALGORITHM_VERSION
            })

        # Обновляем время наблюдаемой активности.
        # Доверенный профиль пока не изменяем.
        if success and not disabled:
            last_success[user_id] = timestamp

        if success:
            attempts.clear()

    return incidents


if __name__ == "__main__":
    logs = get_auth_logs()
    incidents = analyze(logs)

    print("Анализ завершён!")
    print(f"Записей журнала: {len(logs)}")
    print(f"Обнаружено событий: {len(incidents)}")

    print("\nРаспределение риска:")

    for level in ["high", "medium", "low"]:
        count = sum(
            event["risk_level"] == level
            for event in incidents
        )

        print(f"{level}: {count}")

    print("\nТри наиболее опасных события:")

    incidents.sort(
        key=lambda event: event["risk_score"],
        reverse=True
    )

    for event in incidents[:3]:
        print("\n" + "-" * 40)
        print("Сотрудник:", event["username"])
        print("Роль:", event["role"])
        print("IP:", event["ip_address"])
        print("Время:", event["detected_at"])
        print("Риск:", event["risk_score"])
        print("Уровень:", event["risk_level"])

        for reason in event["reasons"]:
            print(
                f"+{reason['points']} — "
                f"{reason['name']}: "
                f"{reason['details']}"
            )
