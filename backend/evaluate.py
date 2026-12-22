
import json
from collections import defaultdict

from backend.database import ROOT
from backend.repository import get_auth_logs
from backend.analyzer import analyze
from backend.profiles import build_profiles, parse_time

from backend.scoring import (
    ALGORITHM_VERSION,
    MEDIUM_THRESHOLD,
    HIGH_THRESHOLD
)


def evaluate():
    path = ROOT / "data" / "scenarios.json"

    with open(path, encoding="utf-8") as file:
        data = json.load(file)

    scenarios = data["scenarios"]
    labels = data["labels"]

    logs = get_auth_logs()
    incidents = analyze(logs)

    _, learn_end = build_profiles(logs)

    logs_by_id = {
        log["id"]: log for log in logs
    }

    scenario_logs = defaultdict(set)

    for label in labels:
        scenario_logs[label["scenario_id"]].add(
            label["log_id"]
        )

    scores = defaultdict(int)

    # Сопоставляем обнаруженные события с журналом
    for incident in incidents:
        for log_id in incident["log_ids"]:
            scores[log_id] = max(
                scores[log_id],
                incident["risk_score"]
            )

    high_count = 0
    medium_count = 0
    low_count = 0
    missed_count = 0
    excluded_count = 0

    print("=" * 65)
    print("ТЕСТИРОВАНИЕ АЛГОРИТМА CLEANIES")
    print("Версия:", ALGORITHM_VERSION)
    print("Сценариев:", len(scenarios))
    print("Размеченных записей:", len(labels))
    print("Окончание обучения:", learn_end)
    print("=" * 65)

    for scenario in scenarios:
        scenario_id = scenario["id"]
        log_ids = scenario_logs[scenario_id]

        eligible_ids = {
            log_id
            for log_id in log_ids
            if log_id in logs_by_id
            and parse_time(
                logs_by_id[log_id]["timestamp"]
            ) >= learn_end
        }

        max_score = max(
            (scores[log_id] for log_id in eligible_ids),
            default=0
        )

        if not eligible_ids:
            status = "EXCLUDED"
            excluded_count += 1

        elif max_score >= HIGH_THRESHOLD:
            status = "HIGH"
            high_count += 1

        elif max_score >= MEDIUM_THRESHOLD:
            status = "MEDIUM"
            medium_count += 1

        elif max_score > 0:
            status = "LOW"
            low_count += 1

        else:
            status = "MISSED"
            missed_count += 1

        print(
            f"{scenario_id} | "
            f"{status:8} | "
            f"{max_score:3}/100 | "
            f"{scenario['title']}"
        )

    print("\n" + "=" * 65)
    print("ИТОГОВЫЕ РЕЗУЛЬТАТЫ")
    print("=" * 65)

    print("High:", high_count)
    print("Medium:", medium_count)
    print("Low:", low_count)
    print("Без срабатывания:", missed_count)
    print("Вне периода проверки:", excluded_count)

    tested = (
        high_count
        + medium_count
        + low_count
        + missed_count
    )

    alerted = high_count + medium_count

    if tested:
        print(
            "Сценариев с риском Medium/High: "
            f"{alerted}/{tested} "
            f"({alerted / tested * 100:.2f}%)"
        )

    # Отдельная статистика неразмеченных записей
    labeled_ids = {
        label["log_id"] for label in labels
    }

    unlabeled_alerts = {
        log_id
        for log_id, score in scores.items()
        if log_id not in labeled_ids
        and score >= MEDIUM_THRESHOLD
    }

    print(
        "\nНеразмеченных записей, связанных "
        "с событиями Medium/High:",
        len(unlabeled_alerts)
    )


if __name__ == "__main__":
    evaluate()
