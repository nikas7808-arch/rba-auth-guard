
import json
from collections import Counter
from datetime import datetime, timedelta, timezone

from backend.database import ROOT
from backend.repository import get_auth_logs
from backend.analyzer import analyze, ALGORITHM_VERSION
from backend.profiles import build_profiles, parse_time
from backend.grouping import group_incidents
from backend.scoring import MEDIUM_THRESHOLD, get_risk_level


def evaluate(logs, events, data):
    _, learn_end = build_profiles(logs)

    times = {log["id"]: parse_time(log["timestamp"]) for log in logs}

    labels = {
        row["log_id"]: row["scenario_id"]
        for row in data["labels"]
    }

    results = Counter()

    print("=" * 70)
    print("ТЕСТИРОВАНИЕ CLEANIES")
    print("Версия:", ALGORITHM_VERSION)
    print("Сценариев:", len(data["scenarios"]))
    print("Размеченных записей:", len(labels))
    print("Окончание обучения:", learn_end)
    print("=" * 70)

    for scenario in data["scenarios"]:
        sid = scenario["id"]

        ids = {
            i for i, s in labels.items()
            if s == sid and times[i] >= learn_end
        }

        if not ids:
            results["excluded"] += 1
            continue

        related = [
            e for e in events
            if ids.intersection(e["log_ids"])
        ]

        direct = [
            e for e in events
            if e["trigger_log_id"] in ids
        ]

        best = max(
            related,
            key=lambda e: e["risk_score"],
            default=None
        )

        score = best["risk_score"] if best else 0
        level = get_risk_level(score) if best else "missed"
        results[level] += 1

        direct_score = max(
            (e["risk_score"] for e in direct),
            default=0
        )

        detections = [
            parse_time(e["detected_at"])
            for e in related
            if e["risk_score"] >= MEDIUM_THRESHOLD
        ]

        delay = (
            (min(detections) - min(times[i] for i in ids))
            .total_seconds()
            if detections else None
        )

        delay_text = f"{delay:.0f} с" if delay is not None else "—"

        print(
            f"{sid} | {level.upper():7} | "
            f"{score:3}/100 | прямой: {direct_score:3} | "
            f"{delay_text:8} | {scenario['title']}"
        )

        if best and score < MEDIUM_THRESHOLD:
            for reason in best["reasons"]:
                print(f"    +{reason['points']} {reason['name']}: {reason['details']}")

    total = sum(results.values()) - results["excluded"]
    detected = results["high"] + results["medium"]

    print("\nИТОГОВЫЕ РЕЗУЛЬТАТЫ")

    for level in ("high", "medium", "low", "missed", "excluded"):
        print(f"{level}: {results[level]}")

    if total:
        print(f"Recall по сценариям: {detected}/{total} ({detected / total:.2%})")

    # Неразмеченные события — кандидаты на проверку.
    attention = [
        e for e in events
        if e["risk_score"] >= MEDIUM_THRESHOLD
    ]

    unknown_ids = {
        i for e in attention
        for i in e["log_ids"]
        if i not in labels
    }

    unknown_events = [
        e for e in attention
        if e["trigger_log_id"] not in labels
    ]

    print("\nКАНДИДАТЫ НА ЛОЖНЫЕ СРАБАТЫВАНИЯ")
    print("Неразмеченных связанных записей:", len(unknown_ids))
    print("Неразмеченных событий Medium/High:", len(unknown_events))

    causes = Counter(
        r["rule_id"]
        for e in unknown_events
        for r in e["reasons"]
    )

    for rule, count in causes.most_common():
        print(f"{rule}: {count}")

    print("\nПРОВЕРКА ГРУППИРОВКИ")

    incidents = group_incidents(events, logs)

    before = {i for e in events for i in e["log_ids"]}
    after = {i for e in incidents for i in e["log_ids"]}

    assert before == after
    assert sum(e["event_count"] for e in incidents) == len(events)

    print("Событий:", len(events))
    print("Инцидентов:", len(incidents))
    print("[OK] Все связи с журналом сохранены")


def control_test():
    logs = []
    labels = {}
    start = datetime(2026, 1, 1, 8, tzinfo=timezone.utc)
    disabled_at = start + timedelta(days=22, hours=2)

    def add(user, timestamp, result="success",
            ip="10.20.1.10", device="Windows", label=None):

        log_id = len(logs) + 1

        logs.append({
            "id": log_id,
            "user_id": user,
            "username": f"test.user{user}",
            "department": "Тестовый отдел",
            "role": "Сотрудник",
            "timestamp": timestamp.isoformat(),
            "result": result,
            "ip_address": ip,
            "device_type": device,
            "disabled_at": disabled_at.isoformat() if user == 2 else None,
            "access_level": 1,
            "access_level_source": "unknown"
        })

        if label is not None:
            labels[log_id] = label

    # История обычных дневных и ночных смен.
    for day in range(21):
        add(1, start + timedelta(days=day))
        add(2, start + timedelta(days=day, hours=15))

    add(1, start + timedelta(days=21), label=False)

    add(1, start + timedelta(days=21, minutes=1),
        result="fail", label=False)

    add(2, start + timedelta(days=21, hours=15), label=False)

    add(1, start + timedelta(days=22, hours=-5),
        ip="192.0.2.10", device="Linux", label=True)

    add(2, start + timedelta(days=22, hours=15), label=True)

    events = analyze(logs)

    scores = {
        e["trigger_log_id"]: e["risk_score"]
        for e in events
    }

    tp = fp = tn = fn = 0

    print("\nКОНТРОЛЬНЫЕ ТЕСТЫ")

    for log_id, actual in labels.items():
        score = scores.get(log_id, 0)
        predicted = score >= MEDIUM_THRESHOLD

        tp += int(actual and predicted)
        fp += int(not actual and predicted)
        tn += int(not actual and not predicted)
        fn += int(actual and not predicted)

        print(
            f"Запись {log_id}: "
            f"{'угроза' if actual else 'норма'}, "
            f"риск {score}, "
            f"{'OK' if actual == predicted else 'ERROR'}"
        )

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    fpr = fp / (fp + tn) if fp + tn else 0

    print(f"\nTP: {tp}, FP: {fp}, TN: {tn}, FN: {fn}")
    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")
    print(f"F1-score: {f1:.2%}")
    print(f"False Positive Rate: {fpr:.2%}")

    print("Метрики относятся только к пяти контрольным входам.")


if __name__ == "__main__":
    with open(ROOT / "data" / "scenarios.json", encoding="utf-8") as file:
        data = json.load(file)

    logs = get_auth_logs()
    events = analyze(logs)

    evaluate(logs, events, data)
    control_test()
