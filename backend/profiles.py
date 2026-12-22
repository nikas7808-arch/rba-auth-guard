
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network


LEARN_DAYS = 21

MEDIUM_CONFIDENCE_LOGINS = 8
HIGH_CONFIDENCE_LOGINS = 20

TIME_INTERVAL_MINUTES = 30
TIME_INTERVALS = 48
NEAR_INTERVALS = 3


# ==========================================
# ОБРАБОТКА ВРЕМЕНИ И IP
# ==========================================

def parse_time(value):
    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

    if result.tzinfo is None:
        result = result.replace(
            tzinfo=timezone.utc
        )

    return result.astimezone(timezone.utc)


def get_subnet(ip):
    return str(
        ip_network(
            f"{ip}/24",
            strict=False
        )
    )


def parse_disabled_at(value):
    if value is None or value == "":
        return None

    if (
        isinstance(value, (int, float))
        or str(value).isdigit()
    ):
        timestamp = float(value)

        if timestamp > 100_000_000_000:
            timestamp /= 1000

        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        )

    return parse_time(value)


def is_account_disabled(log, timestamp):
    disabled_at = parse_disabled_at(
        log.get("disabled_at")
    )

    return (
        disabled_at is not None
        and timestamp >= disabled_at
    )


def get_time_interval(timestamp):
    timestamp = parse_time(timestamp)

    return (
        timestamp.hour * 60
        + timestamp.minute
    ) // TIME_INTERVAL_MINUTES


# ==========================================
# ИНДИВИДУАЛЬНЫЙ ПРОФИЛЬ
# ==========================================

@dataclass
class UserProfile:
    username: str
    role: str
    department: str

    total_logins: int = 0

    # Сохраняем прежние поля
    # для совместимости с анализатором.

    hours: Counter = field(
        default_factory=Counter
    )

    weekdays: Counter = field(
        default_factory=Counter
    )

    subnets: Counter = field(
        default_factory=Counter
    )

    devices: Counter = field(
        default_factory=Counter
    )

    last_login: datetime | None = None

    # Получасовые интервалы по логике Claude.

    half_hours: Counter = field(
        default_factory=Counter
    )

    weekend_logins: int = 0

    @property
    def confidence(self):
        if self.total_logins >= HIGH_CONFIDENCE_LOGINS:
            return "high"

        if self.total_logins >= MEDIUM_CONFIDENCE_LOGINS:
            return "medium"

        return "low"

    def update(self, log, timestamp=None):
        if timestamp is None:
            timestamp = parse_time(
                log["timestamp"]
            )
        else:
            timestamp = parse_time(timestamp)

        # Неудачные попытки не формируют
        # доверенный поведенческий профиль.

        if log["result"] != "success":
            return False

        # Входы после отключения доступа
        # также исключаются из обучения.

        if is_account_disabled(log, timestamp):
            return False

        interval = get_time_interval(
            timestamp
        )

        subnet = get_subnet(
            log["ip_address"]
        )

        self.total_logins += 1

        self.hours[timestamp.hour] += 1

        self.half_hours[interval] += 1

        self.weekdays[
            timestamp.weekday()
        ] += 1

        self.subnets[subnet] += 1

        self.devices[
            log["device_type"]
        ] += 1

        if timestamp.weekday() >= 5:
            self.weekend_logins += 1

        if (
            self.last_login is None
            or timestamp > self.last_login
        ):
            self.last_login = timestamp

        return True

    def update_if_trusted(
        self,
        log,
        *,
        suspicious,
        learning=False,
        approved=False
    ):
        # Обновляем профиль только
        # при наличии оснований доверять входу.

        if not (
            learning
            or not suspicious
            or approved
        ):
            return False

        return self.update(log)

    def near_time_count(self, timestamp):
        # Учитываем текущий получасовой интервал
        # и три соседних с каждой стороны.

        interval = get_time_interval(
            timestamp
        )

        count = 0

        for offset in range(
            -NEAR_INTERVALS,
            NEAR_INTERVALS + 1
        ):
            index = (
                interval + offset
            ) % TIME_INTERVALS

            count += self.half_hours[index]

        return count

    def near_time_frequency(self, timestamp):
        if self.total_logins == 0:
            return 0.0

        return (
            self.near_time_count(timestamp)
            / self.total_logins
        )

    def is_weekend_unusual(self, timestamp):
        timestamp = parse_time(timestamp)

        return (
            timestamp.weekday() >= 5
            and self.total_logins >= 15
            and self.weekend_logins == 0
        )


# ==========================================
# ПЕРВОНАЧАЛЬНОЕ ОБУЧЕНИЕ
# ==========================================

def build_profiles(logs):
    profiles = {}

    if not logs:
        return profiles, None

    logs = sorted(
        logs,
        key=lambda log: (
            parse_time(log["timestamp"]),
            log["id"]
        )
    )

    start = parse_time(
        logs[0]["timestamp"]
    )

    learn_end = start + timedelta(
        days=LEARN_DAYS
    )

    for log in logs:
        timestamp = parse_time(
            log["timestamp"]
        )

        if timestamp >= learn_end:
            break

        if log["result"] != "success":
            continue

        if is_account_disabled(log, timestamp):
            continue

        user_id = log["user_id"]

        if user_id not in profiles:
            profiles[user_id] = UserProfile(
                username=log["username"],
                role=log["role"],
                department=log["department"]
            )

        profiles[user_id].update_if_trusted(
            log,
            suspicious=False,
            learning=True
        )

    return profiles, learn_end


# ==========================================
# ПРОВЕРКА ПОВЕДЕНЧЕСКИХ ПРОФИЛЕЙ
# ==========================================

def test_profiles():
    profile = UserProfile(
        username="test.user",
        role="Тестовая роль",
        department="Тестовый отдел"
    )

    log = {
        "id": 1,
        "user_id": 1,
        "username": "test.user",
        "role": "Тестовая роль",
        "department": "Тестовый отдел",
        "timestamp": "2026-01-03T23:30:00+00:00",
        "result": "success",
        "ip_address": "10.20.1.15",
        "device_type": "Ноутбук Windows",
        "disabled_at": None
    }

    assert profile.update_if_trusted(
        log,
        suspicious=False,
        learning=True
    )

    assert profile.total_logins == 1
    assert profile.half_hours[47] == 1
    assert profile.hours[23] == 1

    print("[OK] Получасовые интервалы")

    assert profile.near_time_count(
        "2026-01-04T00:00:00+00:00"
    ) == 1

    print("[OK] Соседние интервалы через полночь")

    assert profile.weekend_logins == 1

    print("[OK] Учёт выходных")

    assert profile.confidence == "low"

    assert not profile.update_if_trusted(
        log,
        suspicious=True
    )

    assert profile.total_logins == 1

    print("[OK] Подозрительный вход исключён из обучения")

    failed_log = {
        **log,
        "result": "fail"
    }

    assert not profile.update_if_trusted(
        failed_log,
        suspicious=False
    )

    print("[OK] Неудачный вход исключён из обучения")

    disabled_log = {
        **log,
        "disabled_at": "2026-01-01T00:00:00+00:00"
    }

    assert not profile.update_if_trusted(
        disabled_log,
        suspicious=False,
        approved=True
    )

    print("[OK] Отключённый аккаунт исключён из обучения")

    approved_log = {
        **log,
        "id": 2,
        "timestamp": "2026-01-04T00:00:00+00:00"
    }

    assert profile.update_if_trusted(
        approved_log,
        suspicious=True,
        approved=True
    )

    assert profile.total_logins == 2

    print("[OK] Одобренный вход обновляет профиль")

    normal_log = {
        **log,
        "id": 3,
        "timestamp": "2026-01-05T08:00:00+00:00"
    }

    assert profile.update_if_trusted(
        normal_log,
        suspicious=False
    )

    assert profile.total_logins == 3

    print("[OK] Адаптивное обучение")

    for number in range(17):
        next_log = {
            **normal_log,
            "id": 4 + number,
            "timestamp": (
                parse_time(normal_log["timestamp"])
                + timedelta(days=number + 1)
            ).isoformat()
        }

        profile.update_if_trusted(
            next_log,
            suspicious=False
        )

        if profile.total_logins == 8:
            assert profile.confidence == "medium"

    assert profile.total_logins == 20
    assert profile.confidence == "high"

    print("[OK] Уровни уверенности профиля")

    print("\nВсе тесты профилей пройдены!")


if __name__ == "__main__":
    from backend.repository import get_auth_logs

    logs = get_auth_logs()

    profiles, learn_end = build_profiles(logs)

    print("Записей журнала:", len(logs))
    print("Период обучения:", LEARN_DAYS, "дней")
    print("Окончание обучения:", learn_end)
    print("Сформировано профилей:", len(profiles))

    print("\nУверенность профилей:")

    for level in ("high", "medium", "low"):
        count = sum(
            profile.confidence == level
            for profile in profiles.values()
        )

        print(f"{level}: {count}")

    print("\nТестирование профилей:\n")

    test_profiles()
