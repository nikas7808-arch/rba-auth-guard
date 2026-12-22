
from collections import defaultdict

from backend.repository import get_auth_logs

from backend.profiles import (
    UserProfile,
    build_profiles,
    parse_time
)


def build_role_profiles(logs, learn_end):
    profiles = {}

    members = defaultdict(set)

    for log in logs:
        timestamp = parse_time(log["timestamp"])

        if timestamp >= learn_end:
            continue

        if log["result"] != "success":
            continue

        key = (
            log["department"],
            log["role"]
        )

        if key not in profiles:
            profiles[key] = UserProfile(
                username="group",
                role=log["role"],
                department=log["department"]
            )

        profiles[key].update(log)

        members[key].add(log["user_id"])

    return profiles, members


if __name__ == "__main__":
    logs = get_auth_logs()

    _, learn_end = build_profiles(logs)

    profiles, members = build_role_profiles(
        logs,
        learn_end
    )

    print(f"Ролевых профилей: {len(profiles)}")

    for key, profile in profiles.items():
        print("\n" + "-" * 40)

        print("Подразделение:", profile.department)
        print("Роль:", profile.role)
        print("Сотрудников:", len(members[key]))
        print("Успешных входов:", profile.total_logins)

        print("Часы:", dict(sorted(profile.hours.items())))
        print("Подсети:", dict(profile.subnets))
        print("Устройства:", dict(profile.devices))
