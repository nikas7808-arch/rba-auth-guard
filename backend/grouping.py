
from collections import defaultdict, Counter

from backend.repository import get_auth_logs
from backend.analyzer import analyze
from backend.profiles import parse_time


PASSWORD_RULES = {
    "brute_force",
    "slow_brute_force",
    "success_after_failures"
}


def get_group_key(event):
    rule_ids = {
        reason["rule_id"]
        for reason in event["reasons"]
    }

    # Распыление пароля:
    # объединяем события по IP
    if "password_spraying" in rule_ids:
        return (
            "password_spraying",
            event["ip_address"]
        )

    # Перебор паролей:
    # объединяем по аккаунту и IP
    if rule_ids & PASSWORD_RULES:
        return (
            "password_attack",
            event["user_id"],
            event["ip_address"]
        )

    # Остальные события не объединяем
    return None


def merge_events(events, logs_by_id):
    # Берём событие с максимальным риском
    strongest = max(
        events,
        key=lambda event: event["risk_score"]
    )

    merged = dict(strongest)

    log_ids = set()

    for event in events:
        log_ids.update(event["log_ids"])

    merged["log_ids"] = sorted(log_ids)

    merged["started_at"] = min(
        (
            event["started_at"]
            for event in events
        ),
        key=parse_time
    )

    merged["detected_at"] = min(
        (
            event["detected_at"]
            for event in events
        ),
        key=parse_time
    )

    merged["last_seen_at"] = max(
        (
            event["detected_at"]
            for event in events
        ),
        key=parse_time
    )

    merged["event_count"] = len(events)

    # Получаем все затронутые аккаунты
    affected_users = {
        logs_by_id[log_id]["username"]
        for log_id in log_ids
        if log_id in logs_by_id
    }

    merged["affected_users"] = sorted(
        affected_users
    )

    merged["affected_users_count"] = len(
        affected_users
    )

    # Убираем повторяющиеся причины
    all_reasons = {}

    for event in events:
        for reason in event["reasons"]:
            rule_id = reason["rule_id"]

            if (
                rule_id not in all_reasons
                or reason["points"]
                > all_reasons[rule_id]["points"]
            ):
                all_reasons[rule_id] = dict(reason)

    # Причины максимальной оценки риска
    # остаются в поле reasons.
    # Остальные сохраняются отдельно.
    merged["all_reasons"] = list(
        all_reasons.values()
    )

    group_key = get_group_key(strongest)

    merged["incident_type"] = (
        group_key[0]
        if group_key
        else "single_event"
    )

    if merged["incident_type"] == "password_spraying":
        merged["user_id"] = None
        merged["username"] = None
        merged["role"] = None
        merged["department"] = None

    return merged


def group_incidents(events, logs):
    logs_by_id = {
        log["id"]: log
        for log in logs
    }

    groups = defaultdict(list)
    result = []

    events = sorted(
        events,
        key=lambda event: parse_time(
            event["detected_at"]
        )
    )

    for event in events:
        key = get_group_key(event)

        if key is None:
            result.append(
                merge_events(
                    [event],
                    logs_by_id
                )
            )
            continue

        event_ids = set(event["log_ids"])

        matching = []

        # Объединяем только события,
        # имеющие общие записи журнала
        for group in groups[key]:
            if event_ids & group["log_ids"]:
                matching.append(group)

        if not matching:
            groups[key].append({
                "events": [event],
                "log_ids": event_ids
            })
            continue

        combined_events = [event]
        combined_ids = set(event_ids)

        for group in matching:
            combined_events.extend(
                group["events"]
            )

            combined_ids.update(
                group["log_ids"]
            )

            groups[key].remove(group)

        groups[key].append({
            "events": combined_events,
            "log_ids": combined_ids
        })

    for group_list in groups.values():
        for group in group_list:
            result.append(
                merge_events(
                    group["events"],
                    logs_by_id
                )
            )

    result.sort(
        key=lambda event: (
            event["risk_score"],
            parse_time(event["detected_at"])
        ),
        reverse=True
    )

    return result


if __name__ == "__main__":
    logs = get_auth_logs()

    events = analyze(logs)

    incidents = group_incidents(
        events,
        logs
    )

    print("Группировка завершена!")
    print("Событий до группировки:", len(events))
    print("Инцидентов после группировки:", len(incidents))

    removed = len(events) - len(incidents)

    print("Сокращение предупреждений:", removed)

    if events:
        print(
            "Сокращение в процентах:",
            f"{removed / len(events) * 100:.2f}%"
        )

    print("\nРаспределение риска:")

    levels = Counter(
        incident["risk_level"]
        for incident in incidents
    )

    for level in ["high", "medium", "low"]:
        print(f"{level}: {levels[level]}")

    print("\nТипы инцидентов:")

    types = Counter(
        incident["incident_type"]
        for incident in incidents
    )

    for name, count in types.items():
        print(f"{name}: {count}")

    # Проверяем сохранность связанных записей
    before_ids = {
        log_id
        for event in events
        for log_id in event["log_ids"]
    }

    after_ids = {
        log_id
        for incident in incidents
        for log_id in incident["log_ids"]
    }

    assert before_ids == after_ids

    assert sum(
        incident["event_count"]
        for incident in incidents
    ) == len(events)

    print("\nВсе исходные связи сохранены!")

    print("\nПримеры объединённых инцидентов:")

    combined = [
        incident
        for incident in incidents
        if incident["event_count"] > 1
    ]

    for incident in combined[:3]:
        print("\n" + "-" * 40)

        print("Тип:", incident["incident_type"])
        print("IP:", incident["ip_address"])
        print("Риск:", incident["risk_score"])
        print("Начало:", incident["started_at"])
        print("Обнаружение:", incident["detected_at"])
        print("Последнее событие:", incident["last_seen_at"])

        print(
            "Объединено предупреждений:",
            incident["event_count"]
        )

        print(
            "Связанных записей журнала:",
            len(incident["log_ids"])
        )

        print(
            "Затронуто аккаунтов:",
            incident["affected_users_count"]
        )

        print(
            "Аккаунты:",
            ", ".join(incident["affected_users"])
        )
