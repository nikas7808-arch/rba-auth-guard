
from collections import defaultdict, deque, Counter
from datetime import timedelta

from backend.repository import get_auth_logs, get_feedback_records
from backend.profiles import (
    UserProfile, build_profiles, parse_time,
    get_subnet, is_account_disabled
)
from backend.role_profiles import build_context_profiles
from backend.attack_patterns import AttackDetector
from backend.scoring import (
    RULES, WINDOW_MINUTES, MIN_PROFILE_LOGINS,
    ACCUM_WINDOW_HOURS, brute_force_points,
    idle_points, make_reason, calculate_score, round_points
)

ALGORITHM_VERSION = "3.0.1"

MIN_ROLE_MEMBERS = 3
MIN_ROLE_LOGINS = 30
ROLE_COMMON_FREQUENCY = 0.05
UNUSUAL_TIME_FREQUENCY = 0.02


def reliable_group(context, key, profile, user_id):
    group = context.profiles.get(key)
    members = context.members.get(key, set())

    if (
        group is not None
        and len(members - {user_id}) >= MIN_ROLE_MEMBERS
        and group.total_logins - profile.total_logins >= MIN_ROLE_LOGINS
    ):
        return group

    return None


def other_frequency(group, profile, counter):
    if group is None:
        return 0.0

    total = group.total_logins - profile.total_logins
    count = counter(group) - counter(profile)

    return max(0, count) / total if total > 0 else 0.0


def profile_reasons(log, timestamp, profile, context, last_success):
    reasons = []
    user_id = log["user_id"]
    subnet = get_subnet(log["ip_address"])
    device = log["device_type"]

    peer = reliable_group(
        context, ("peer", log["department"], log["role"]),
        profile, user_id
    )
    department = reliable_group(
        context, ("department", log["department"]),
        profile, user_id
    )
    role = reliable_group(
        context, ("role", log["role"]),
        profile, user_id
    )

    near = lambda p: p.near_time_count(timestamp)
    weekend = lambda p: p.weekend_logins

    personal = profile.total_logins >= MIN_PROFILE_LOGINS
    reference = department or role

    if personal:
        frequency = profile.near_time_frequency(timestamp)
        weekend_unusual = profile.is_weekend_unusual(timestamp)
        reference_name = "личный профиль"

    elif reference:
        frequency = other_frequency(reference, profile, near)
        weekend_unusual = (
            timestamp.weekday() >= 5
            and other_frequency(reference, profile, weekend) == 0
        )
        reference_name = (
            "профиль подразделения" if department else "профиль роли"
        )

    else:
        frequency = None
        weekend_unusual = False
        reference_name = "недостаточно истории"

    # Время входа и выходные.
    if frequency is not None and (
        frequency < UNUSUAL_TIME_FREQUENCY or weekend_unusual
    ):
        points = RULES["unusual_time"].points

        if frequency >= UNUSUAL_TIME_FREQUENCY and weekend_unusual:
            details = "Нетипичная активность в выходной"
            counter = weekend
        else:
            details = (
                f"Вход в {timestamp:%H:%M} UTC, "
                f"частота около этого времени: {frequency:.1%}"
            )
            counter = near

            if frequency > 0:
                points = round_points(points * 0.8)

        if not personal:
            points //= 2
        elif other_frequency(peer, profile, counter) >= ROLE_COMMON_FREQUENCY:
            points = min(points, 10)
            details += "; типично для коллег"

        reasons.append(make_reason(
            "unusual_time", f"{details}; {reference_name}", points
        ))

    # Сеть и устройство.
    if profile.total_logins >= 3:
        features = [
            ("new_subnet", "subnets", subnet, 10),
            ("new_device", "devices", device, 5)
        ]

        for rule_id, attribute, value, reduced in features:
            if value in getattr(profile, attribute):
                continue

            points = RULES[rule_id].points
            details = str(value)

            frequency = other_frequency(
                peer, profile,
                lambda p: getattr(p, attribute)[value]
            )

            if frequency >= ROLE_COMMON_FREQUENCY:
                points = reduced
                details += "; типично для коллег"

            reasons.append(make_reason(rule_id, details, points))

        if subnet not in profile.subnets and not log["ip_address"].startswith("10."):
            reasons.append(make_reason(
                "external_ip",
                f"IP {log['ip_address']} вне сети предприятия 10.0.0.0/8"
            ))

        # Простой рассчитывается по фактическим входам,
        # а не по последнему обновлению доверенного профиля.
        if log["result"] == "success" and last_success is not None:
            gap = timestamp - last_success
            points = idle_points(gap.days)

            if points:
                reasons.append(make_reason(
                    "inactive_account",
                    f"Без успешных входов: {gap.days} дней",
                    points
                ))

    return reasons, reference_name


def analyze(logs, feedback=()):
    logs = sorted(
        logs, key=lambda row: (parse_time(row["timestamp"]), row["id"])
    )

    if not logs:
        return []

    profiles, learn_end = build_profiles(logs)
    context = build_context_profiles(logs, learn_end)

    detector = AttackDetector(dynamic=True)
    failures = defaultdict(deque)
    history = defaultdict(deque)

    last_success = {
        user_id: profile.last_login
        for user_id, profile in profiles.items()
    }

    log_times = {
        log["id"]: parse_time(log["timestamp"]) for log in logs
    }

    marks = {
        row["incident_key"]: row["status"]
        for row in feedback
        if row.get("incident_type") == "single_event"
        and row.get("incident_key")
    }

    events = []
    window = timedelta(minutes=WINDOW_MINUTES)
    accum_window = timedelta(hours=ACCUM_WINDOW_HOURS)

    for log in logs:
        timestamp = log_times[log["id"]]

        if timestamp < learn_end:
            continue

        user_id = log["user_id"]
        ip = log["ip_address"]
        success = log["result"] == "success"
        disabled = is_account_disabled(log, timestamp)

        if user_id not in profiles:
            profiles[user_id] = UserProfile(
                log["username"], log["role"], log["department"]
            )

        profile = profiles[user_id]
        key = (user_id, ip)
        event_key = f"login:{log['id']}"

        reasons, reference = profile_reasons(
            log, timestamp, profile, context,
            last_success.get(user_id)
        )

        related_ids = {log["id"]}

        # Обычный перебор.
        attempts = failures[key]

        while attempts and attempts[0][0] < timestamp - window:
            attempts.popleft()

        if not success:
            attempts.append((timestamp, log["id"]))

        points = brute_force_points(len(attempts))

        if points:
            reasons.append(make_reason(
                "brute_force",
                f"{len(attempts)} ошибок за последние {WINDOW_MINUTES} минут",
                points
            ))
            related_ids.update(row[1] for row in attempts)

            if success:
                reasons.append(make_reason(
                    "success_after_failures",
                    f"Успешный вход после {len(attempts)} ошибок"
                ))

        # Распыление пароля и медленный перебор.
        attack_reasons, attack_ids = detector.check(log, timestamp)
        reasons.extend(attack_reasons)
        related_ids.update(attack_ids)

        if disabled:
            rule_id = (
                "disabled_account" if success
                else "disabled_account_attempt"
            )
            reasons.append(make_reason(
                rule_id, f"Доступ отключён: {log['disabled_at']}"
            ))

        # Накопление риска.
        previous = history[key]

        while previous and previous[0][0] < timestamp - accum_window:
            previous.popleft()

        assessment = calculate_score(
            reasons,
            dynamic=True,
            prior_scores=[row[1] for row in previous],
            access_level=log.get("access_level"),
            access_level_source=log.get("access_level_source", "unknown")
        )

        if reasons:
            events.append({
                "user_id": user_id,
                "username": log["username"],
                "role": log["role"],
                "department": log["department"],
                "ip_address": ip,
                "device_type": log["device_type"],
                "success": success,
                "incident_key": event_key,
                "trigger_log_id": log["id"],
                "started_at": min(
                    log_times[i] for i in related_ids
                ).isoformat(),
                "detected_at": timestamp.isoformat(),

                **assessment,

                "profile_confidence": profile.confidence,
                "profile_reference": reference,
                "profile_snapshot": {
                    "n": profile.total_logins,
                    "half": [profile.half_hours[i] for i in range(48)],
                    "nets": list(profile.subnets.items()),
                    "devs": list(profile.devices.items()),
                    "last": (
                        profile.last_login.isoformat()
                        if profile.last_login else None
                    )
                },
                "log_ids": sorted(related_ids),
                "algorithm_version": ALGORITHM_VERSION
            })

            previous.append((timestamp, assessment["base_score"]))

        # Доверенный профиль и фактическая активность
        # обновляются независимо друг от друга.
        mark = marks.get(event_key)
        approved = mark == "false_positive"
        suspicious = bool(reasons) or mark == "confirmed"

        profile.update_if_trusted(
            log, suspicious=suspicious, approved=approved
        )
        context.update(
            log, suspicious=suspicious, approved=approved
        )

        if success:
            attempts.clear()

            if not disabled:
                last_success[user_id] = timestamp

    return events


if __name__ == "__main__":
    import sys

    logs = get_auth_logs()
    feedback = (
        get_feedback_records(ALGORITHM_VERSION)
        if "--with-feedback" in sys.argv else []
    )

    events = analyze(logs, feedback)

    print("Анализ завершён!")
    print("Версия:", ALGORITHM_VERSION)
    print("Записей журнала:", len(logs))
    print("Обнаружено событий:", len(events))

    print("\nРаспределение риска:")
    levels = Counter(e["risk_level"] for e in events)

    for level in ("high", "medium", "low"):
        print(f"{level}: {levels[level]}")

    print("\nСрабатывания отдельных правил:")
    rules = Counter(
        r["rule_id"] for e in events for r in e["reasons"]
    )

    for rule_id, count in sorted(rules.items()):
        print(f"{rule_id}: {count}")

    adjusted = sum(
        any("типично для коллег" in r["details"] for r in e["reasons"])
        for e in events
    )

    print("\nСобытий со сниженным риском по роли:", adjusted)
    print("Событий с накоплением риска:",
          sum(e["accum_bonus"] > 0 for e in events))
    print("Событий с известной критичностью:",
          sum(e["impact_level"] is not None for e in events))
