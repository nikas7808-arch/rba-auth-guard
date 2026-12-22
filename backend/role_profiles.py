
from collections import defaultdict

from backend.profiles import (
    UserProfile, parse_time, is_account_disabled
)


class ContextProfiles:
    def __init__(self):
        self.profiles = {}
        self.members = defaultdict(set)

    def update(self, log, *, suspicious=False,
               learning=False, approved=False):

        timestamp = parse_time(log["timestamp"])

        if log["result"] != "success":
            return False

        if is_account_disabled(log, timestamp):
            return False

        if suspicious and not (learning or approved):
            return False

        department = log["department"]
        role = log["role"]

        keys = [
            ("department", department),
            ("role", role),
            ("peer", department, role)
        ]

        for key in keys:
            if key not in self.profiles:
                self.profiles[key] = UserProfile(
                    username=str(key),
                    role=role,
                    department=department
                )

            self.profiles[key].update(log, timestamp)
            self.members[key].add(log["user_id"])

        return True

    def get_department(self, department):
        return self.profiles.get(("department", department))

    def get_role(self, role):
        return self.profiles.get(("role", role))

    def get_peer(self, department, role):
        return self.profiles.get(("peer", department, role))


def build_context_profiles(logs, learn_end):
    context = ContextProfiles()

    if learn_end is None:
        return context

    for log in logs:
        if parse_time(log["timestamp"]) < learn_end:
            context.update(log, learning=True)

    return context


# Совместимость с текущим анализатором.
def build_role_profiles(logs, learn_end):
    context = build_context_profiles(logs, learn_end)

    profiles = {
        key[1:]: profile
        for key, profile in context.profiles.items()
        if key[0] == "peer"
    }

    members = {
        key[1:]: users
        for key, users in context.members.items()
        if key[0] == "peer"
    }

    return profiles, members


def test_context_profiles():
    context = ContextProfiles()

    log = {
        "user_id": 1,
        "department": "Склад",
        "role": "Кладовщик",
        "timestamp": "2026-01-05T08:00:00+00:00",
        "result": "success",
        "ip_address": "10.30.1.15",
        "device_type": "Терминал",
        "disabled_at": None
    }

    assert context.update(log, learning=True)

    assert context.get_department("Склад").total_logins == 1
    assert context.get_role("Кладовщик").total_logins == 1
    assert context.get_peer("Склад", "Кладовщик").total_logins == 1

    print("[OK] Три вида групповых профилей")

    assert not context.update(log, suspicious=True)
    assert context.get_role("Кладовщик").total_logins == 1

    print("[OK] Подозрительный вход исключён из обучения")

    assert context.update(
        {**log, "user_id": 2},
        suspicious=True,
        approved=True
    )

    assert context.get_role("Кладовщик").total_logins == 2
    assert len(context.members[("role", "Кладовщик")]) == 2

    print("[OK] Обучение после одобрения дежурным")
    print("[OK] Учёт участников группы")

    print("\nВсе тесты групповых профилей пройдены!")


if __name__ == "__main__":
    from backend.repository import get_auth_logs
    from backend.profiles import build_profiles

    logs = get_auth_logs()
    _, learn_end = build_profiles(logs)
    context = build_context_profiles(logs, learn_end)

    print("Записей журнала:", len(logs))

    for kind, title in (
        ("department", "Профилей подразделений"),
        ("role", "Профилей должностей"),
        ("peer", "Профилей коллег")
    ):
        count = sum(
            key[0] == kind for key in context.profiles
        )
        print(f"{title}: {count}")

    print("\nТестирование:\n")
    test_context_profiles()
