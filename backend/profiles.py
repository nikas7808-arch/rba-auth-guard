
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_network

from backend.repository import get_auth_logs


LEARN_DAYS = 21


def parse_time(value):
    return datetime.fromisoformat(value)


def get_subnet(ip):
    return str(ip_network(f"{ip}/24", strict=False))


@dataclass
class UserProfile:
    username: str
    role: str | None = None
    department: str | None = None

    total_logins: int = 0

    hours: Counter = field(default_factory=Counter)
    weekdays: Counter = field(default_factory=Counter)
    subnets: Counter = field(default_factory=Counter)
    devices: Counter = field(default_factory=Counter)

    last_login: datetime | None = None

    def update(self, log):
        timestamp = parse_time(log["timestamp"])

        self.total_logins += 1
        self.hours[timestamp.hour] += 1
        self.weekdays[timestamp.weekday()] += 1

        self.subnets[get_subnet(log["ip_address"])] += 1
        self.devices[log["device_type"]] += 1

        self.last_login = timestamp


def build_profiles(logs, learn_days=LEARN_DAYS):
    if not logs:
        raise ValueError("Журнал пуст")

    logs = sorted(
        logs,
        key=lambda log: (
            parse_time(log["timestamp"]),
            log["id"]
        )
    )

    start = parse_time(logs[0]["timestamp"])
    learn_end = start + timedelta(days=learn_days)

    profiles = {}

    for log in logs:
        timestamp = parse_time(log["timestamp"])

        # Не используем записи после периода обучения
        if timestamp >= learn_end:
            break

        # Неудачные входы не считаем нормальным поведением
        if log["result"] != "success":
            continue

        user_id = log["user_id"]

        if user_id not in profiles:
            profiles[user_id] = UserProfile(
                username=log["username"],
                role=log["role"],
                department=log["department"]
            )

        profiles[user_id].update(log)

    return profiles, learn_end


if __name__ == "__main__":
    logs = get_auth_logs()

    profiles, learn_end = build_profiles(logs)

    print(f"Создано профилей: {len(profiles)}")
    print(f"Окончание обучения: {learn_end}")

    print("\nПримеры профилей:")

    for profile in list(profiles.values())[:3]:
        print("\n" + "-" * 40)

        print(f"Сотрудник: {profile.username}")
        print(f"Роль: {profile.role}")
        print(f"Отдел: {profile.department}")
        print(f"Успешных входов: {profile.total_logins}")

        print("Привычные часы:", dict(profile.hours))
        print("Подсети:", dict(profile.subnets))
        print("Устройства:", dict(profile.devices))
        print("Последний вход:", profile.last_login)
