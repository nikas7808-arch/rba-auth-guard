
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from backend.repository import get_auth_logs
from backend.role_profiles import build_role_profiles
from backend.attack_patterns import AttackDetector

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


MIN_ROLE_MEMBERS = 3
MIN_ROLE_LOGINS = 30
ROLE_COMMON_FREQUENCY = 0.05


def parse_disabled_at(value):
    if value is None or value == "":
        return None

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

    if not logs:
        return []

    profiles, learn_end = build_profiles(logs)

    role_profiles, role_members = build_role_profiles(
        logs,
        learn_end
    )

    log_times = {
        log["id"]: parse_time(log["timestamp"])
        for log in logs
    }

    incidents = []

    failures = defaultdict(deque)
    last_success = {}

    attack_detector = AttackDetector()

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

        while attempts and attempts[0][0] < timestamp - window:
            attempts.popleft()

        if not success:
            attempts.append((timestamp, log["id"]))

        if timestamp < learn_end:
            if success:
                last_success[user_id] = timestamp

            attempts.clear()
            continue

        # 1. Обычный перебор паролей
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

        # 2. Успешный вход после ошибок
        if success and count >= 5:
            reasons.append(
                make_reason(
                    "success_after_failures",
                    f"Успешный вход после {count} ошибок"
                )
            )

        # 3. Password Spraying и медленный перебор
        attack_reasons, attack_ids = attack_detector.check(
            log,
            timestamp
        )

        reasons.extend(attack_reasons)
        related_ids.update(attack_ids)

        # 4. Индивидуальный и ролевой профили
        role_key = (
            log["department"],
            log["role"]
        )

        group = role_profiles.get(role_key)

        group_reliable = (
            group is not None
            and len(role_members[role_key]) >= MIN_ROLE_MEMBERS
            and group.total_logins >= MIN_ROLE_LOGINS
        )

        personal_reliable = (
            profile is not None
            and profile.total_logins >= MIN_PROFILE_LOGINS
        )

        features = [
            (
                "unusual_time",
                "hours",
                timestamp.hour,
                10
            ),
            (
                "new_subnet",
                "subnets",
                get_subnet(ip),
                10
            ),
            (
                "new_device",
                "devices",
                log["device_type"],
                5
            )
        ]

        for rule_id, attribute, value, reduced in features:
            group_common = False

            if attribute == "hours":
                details = f"Вход в {value:02d}:00 UTC"
            else:
                details = str(value)

            if group_reliable:
                group_counts = getattr(group, attribute)

                frequency = (
                    group_counts.get(value, 0)
                    / group.total_logins
                )

                group_common = (
                    frequency >= ROLE_COMMON_FREQUENCY
                )

            if personal_reliable:
                personal_counts = getattr(
                    profile,
                    attribute
                )

                if value in personal_counts:
                    continue

                reason = make_reason(
                    rule_id,
                    details
                )

                if group_common:
                    reason["points"] = reduced

                    reason["details"] += (
                        "; типично для коллег"
                    )

                reasons.append(reason)

            elif group_reliable and not group_common:
                reason = make_reason(
                    rule_id,
                    details
                )

                reason["points"] //= 2

                reason["details"] += (
                    "; нетипично для роли, "
                    "недостаточно личной истории"
                )

                reasons.append(reason)

        # 5. Длительное отсутствие активности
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

        # 6. Отключённые аккаунты
        disabled_at = parse_disabled_at(
            log["disabled_at"]
        )

        disabled = (
            disabled_at is not None
            and timestamp >= disabled_at
        )

        if disabled:
            if success:
                reasons.append(
                    make_reason(
                        "disabled_account",
                        f"Доступ отключён: {disabled_at}"
                    )
                )
            else:
                reasons.append(
                    make_reason(
                        "disabled_account_attempt",
                        f"Попытка отклонена. "
                        f"Доступ отключён: {disabled_at}"
                    )
                )

        # 7. Итоговый риск
        assessment = calculate_score(reasons)

        if reasons:
            started_at = min(
                log_times[log_id]
                for log_id in related_ids
            )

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

        if success and not disabled:
            last_success[user_id] = timestamp

        if success:
            attempts.clear()

    return incidents


if __name__ == "__main__":
    logs = get_auth_logs()
    incidents = analyze(logs)

    print("Анализ завершён!")
    print("Версия:", ALGORITHM_VERSION)
    print("Записей журнала:", len(logs))
    print("Обнаружено событий:", len(incidents))

    print("\nРаспределение риска:")

    for level in ["high", "medium", "low"]:
        count = sum(
            event["risk_level"] == level
            for event in incidents
        )

        print(f"{level}: {count}")

    print("\nСрабатывания отдельных правил:")

    rule_counts = defaultdict(int)

    for event in incidents:
        for reason in event["reasons"]:
            rule_counts[reason["rule_id"]] += 1

    for rule_id, count in sorted(
        rule_counts.items()
    ):
        print(f"{rule_id}: {count}")

    role_adjusted = sum(
        any(
            "типично для коллег" in reason["details"]
            for reason in event["reasons"]
        )
        for event in incidents
    )

    print(
        "\nСобытий со сниженным риском по роли:",
        role_adjusted
    )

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
