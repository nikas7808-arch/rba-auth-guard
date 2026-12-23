from backend.database import get_auth_logs
from backend.database import get_auth_logs, get_feedback_records
from collections import Counter
from collections import defaultdict
from collections import defaultdict, Counter
from collections import defaultdict, deque
from collections import defaultdict, deque, Counter
from dataclasses import dataclass
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from datetime import timedelta
from ipaddress import ip_address, ip_network
import re
from math import floor

LEARN_DAYS = 21

MEDIUM_CONFIDENCE_LOGINS = 8

HIGH_CONFIDENCE_LOGINS = 20

TIME_INTERVAL_MINUTES = 30

TIME_INTERVALS = 48

NEAR_INTERVALS = 3

_ISO_RE = re.compile(
    r"^(?P<head>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?)"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>[zZ]|[+-]\d{2}:?\d{2})?$"
)

def parse_time(value):
    if isinstance(value, datetime):
        result = value
    else:
        raw = str(value).strip()
        m = _ISO_RE.match(raw)
        if not m:
            raise ValueError(f"Некорректный формат времени: {raw}")
        head, frac, tz = m.group("head"), m.group("frac"), m.group("tz")
        if frac:
            head = f"{head}.{(frac + '000000')[:6]}"
        if tz:
            tz = "+00:00" if tz in ("z", "Z") else (f"{tz[:3]}:{tz[3:]}" if ":" not in tz else tz)
            head = f"{head}{tz}"
        result = datetime.fromisoformat(head)

    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)

    return result.astimezone(timezone.utc)

def get_subnet(ip):
    addr = ip_address(str(ip).strip())
    prefix = 24 if addr.version == 4 else 64
    return str(ip_network(f"{addr}/{prefix}", strict=False))

def parse_disabled_at(value):
    if value is None or value == "" or isinstance(value, bool):
        return None

    if isinstance(value, (int, float)):
        timestamp = float(value)
    else:
        raw = str(value).strip()
        try:
            timestamp = float(raw)
        except ValueError:
            return parse_time(raw)

    if timestamp > 100_000_000_000:
        timestamp /= 1000

    return datetime.fromtimestamp(timestamp, tz=timezone.utc)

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

        if not department or not role:
            return False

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

MEDIUM_THRESHOLD = 35

HIGH_THRESHOLD = 60

WINDOW_MINUTES = 5

IDLE_DAYS = 7

MIN_PROFILE_LOGINS = 8

ALGORITHM_VERSION = "3.1.0"

@dataclass(frozen=True)
class Rule:
    name: str
    points: int
    mitre: str | None = None

RULES = {
    "unusual_time": Rule("Необычное время входа", 25),
    "new_subnet": Rule("Новая подсеть", 25),
    "new_device": Rule("Новый тип устройства", 15),
    "inactive_account": Rule("Длительное отсутствие активности", 20),
    "brute_force": Rule("Серия неудачных попыток", 30, "T1110.001"),
    "success_after_failures": Rule("Успешный вход после серии ошибок", 35, "T1110.001"),
    "disabled_account": Rule("Успешный вход после отключения доступа", 90),
    "disabled_account_attempt": Rule("Попытка входа после отключения доступа", 35),
    "password_spraying": Rule("Подозрение на массовый перебор аккаунтов", 70, "T1110.003"),
    "spray_success": Rule("Успешный вход с адреса распыления", 45, "T1110.003"),
    "slow_brute_force": Rule("Подозрение на медленный перебор", 55, "T1110.001")
}

BRUTE_TIERS = [(50, 85), (20, 65), (10, 45), (5, 30)]

def round_points(value):
    return floor(value + 0.5)

def brute_force_points(attempts):
    return next(
        (points for count, points in BRUTE_TIERS if attempts >= count),
        0
    )

def idle_points(days):
    if days < IDLE_DAYS:
        return 0
    base = RULES["inactive_account"].points
    return round_points(base * 1.2) if days >= IDLE_DAYS * 2 else base

def slow_brute_force_points(attempts):
    base = RULES["slow_brute_force"].points
    return base + (20 if attempts >= 50 else 10 if attempts >= 20 else 0)

def get_risk_level(score):
    if score >= HIGH_THRESHOLD:
        return "high"
    if score >= MEDIUM_THRESHOLD:
        return "medium"
    return "low"

def make_reason(rule_id, details="", points=None):
    rule = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "name": rule.name,
        "points": rule.points if points is None else points,
        "details": details,
        "mitre": rule.mitre
    }

def get_impact_level(access_level, source):
    if source in ("verified", "synthetic") and access_level in (1, 2, 3, 4):
        return access_level
    return None

def get_priority_level(risk_level, impact_level):
    if risk_level == "medium" and impact_level in (3, 4):
        return "high"
    return risk_level

def calculate_score(reasons, *, access_level=None,
                    access_level_source="unknown"):
    unique = {}

    for reason in reasons:
        key = reason["rule_id"]
        if key not in unique or reason["points"] > unique[key]["points"]:
            unique[key] = dict(reason)

    reasons = list(unique.values())
    base = sum(r["points"] for r in reasons)
    score = min(100, max(0, base))
    level = get_risk_level(score)
    impact = get_impact_level(access_level, access_level_source)

    return {
        "risk_score": score,
        "risk_level": level,
        "base_score": base,
        "accum_bonus": 0,
        "impact_level": impact,
        "priority_level": get_priority_level(level, impact),
        "reasons": reasons
    }

SPRAY_WINDOW_MINUTES = 30

SPRAY_MIN_USERS = 8

SPRAY_FAILURE_RATIO = 0.6

SPRAY_ACTIVE_HOURS = 2

SLOW_WINDOW_HOURS = 24

SLOW_MIN_FAILURES = 6

SLOW_MIN_DURATION_HOURS = 3

class AttackDetector:
    def __init__(self, dynamic=False):
        self.dynamic = dynamic
        self.ip_attempts = defaultdict(deque)
        self.subnet_attempts = defaultdict(deque)
        self.user_failures = defaultdict(deque)
        self.active_sprays = {}
        self.last_slow = {}

    def check(self, log, timestamp):
        reasons = []
        related_ids = set()

        ip = log["ip_address"]
        subnet = get_subnet(ip)
        subnet_key = ("subnet", subnet)
        user_id = log["user_id"]
        success = log["result"] == "success"

        ip_attempts = self.ip_attempts[ip]
        spray_window = timedelta(minutes=SPRAY_WINDOW_MINUTES)

        while ip_attempts and ip_attempts[0][0] < timestamp - spray_window:
            ip_attempts.popleft()

        if not success or self.dynamic:
            ip_attempts.append((timestamp, user_id, log["id"], success))

        # Распыление пароля с одного IP (доля по уникальным успешным аккаунтам,
        # чтобы повторные входы одного аккаунта атакующего не разбавляли серию).
        failed = [item for item in ip_attempts if not item[3]]
        unique_users = {item[1] for item in failed}
        unique_success_users = {item[1] for item in ip_attempts if item[3]}
        denom = len(failed) + len(unique_success_users)
        ratio = len(failed) / denom if denom else 0

        spraying = (
            len(unique_users) >= SPRAY_MIN_USERS
            and (not self.dynamic or ratio > SPRAY_FAILURE_RATIO)
        )

        if spraying:
            ids = {item[2] for item in failed}

            if self.dynamic:
                self.active_sprays[ip] = (timestamp, ids)

            if not success or not self.dynamic:
                details = (
                    f"{len(unique_users)} разных аккаунтов, "
                    f"{len(failed)} ошибок за {SPRAY_WINDOW_MINUTES} "
                    f"минут с IP {ip}"
                )
                reasons.append(make_reason("password_spraying", details))
                related_ids.update(ids)

        # Распыление пароля с ротацией IP внутри одной подсети (/24 или /64).
        if self.dynamic:
            subnet_attempts = self.subnet_attempts[subnet]
            while subnet_attempts and subnet_attempts[0][0] < timestamp - spray_window:
                subnet_attempts.popleft()
            subnet_attempts.append((timestamp, user_id, log["id"], success, ip))

            sub_failed = [item for item in subnet_attempts if not item[3]]
            sub_users = {item[1] for item in sub_failed}
            sub_ips = {item[4] for item in sub_failed}
            sub_success_users = {item[1] for item in subnet_attempts if item[3]}
            sub_denom = len(sub_failed) + len(sub_success_users)
            sub_ratio = len(sub_failed) / sub_denom if sub_denom else 0
            sub_threshold = max(SPRAY_FAILURE_RATIO, 0.75)

            if (
                not spraying
                and len(sub_users) >= SPRAY_MIN_USERS
                and len(sub_ips) >= 2
                and sub_ratio > sub_threshold
            ):
                ids = {item[2] for item in sub_failed}
                self.active_sprays[subnet_key] = (timestamp, ids)
                if not success:
                    details = (
                        f"{len(sub_users)} разных аккаунтов, "
                        f"{len(sub_failed)} ошибок за {SPRAY_WINDOW_MINUTES} "
                        f"минут в подсети {subnet} (IP-адресов: {len(sub_ips)})"
                    )
                    reasons.append(make_reason("password_spraying", details))
                    related_ids.update(ids)

        # Успешный вход с адреса или подсети недавнего распыления.
        if self.dynamic and success:
            spray_source = None
            for cand_key, label in (
                (ip, f"адреса {ip}, связанного с распылением"),
                (subnet_key, f"подсети {subnet}, связанной с распылением"),
            ):
                entry = self.active_sprays.get(cand_key)
                if entry is None:
                    continue
                detected_at, ids = entry
                if timestamp - detected_at <= timedelta(hours=SPRAY_ACTIVE_HOURS):
                    spray_source = (label, ids)
                    break
                self.active_sprays.pop(cand_key, None)

            if spray_source is not None:
                label, ids = spray_source
                reasons.append(make_reason(
                    "spray_success",
                    f"Успешный вход с {label}"
                ))
                related_ids.update(ids)

        # Медленный перебор, включая попытки с разных IP и победный вход.
        key = user_id if self.dynamic else (user_id, ip)
        attempts = self.user_failures[key]
        slow_window = timedelta(hours=SLOW_WINDOW_HOURS)

        while attempts and attempts[0][0] < timestamp - slow_window:
            attempts.popleft()

        if not success:
            attempts.append((timestamp, log["id"], ip))

        if len(attempts) >= SLOW_MIN_FAILURES:
            duration = attempts[-1][0] - attempts[0][0]

            if duration >= timedelta(hours=SLOW_MIN_DURATION_HOURS):
                fast_count = sum(
                    row[2] == ip
                    and timestamp - row[0] <= timedelta(minutes=WINDOW_MINUTES)
                    for row in attempts
                )
                points = (
                    slow_brute_force_points(len(attempts))
                    if self.dynamic else None
                )
                ip_count = len({row[2] for row in attempts})

                if not self.dynamic:
                    details = (
                        f"{len(attempts)} ошибок за "
                        f"{duration.total_seconds() / 3600:.1f} ч."
                    )
                    reasons.append(make_reason(
                        "slow_brute_force", details, points
                    ))
                    related_ids.update(row[1] for row in attempts)
                elif success and fast_count < 5:
                    details = (
                        f"{len(attempts)} ошибок за "
                        f"{duration.total_seconds() / 3600:.1f} ч., "
                        f"IP-адресов: {ip_count}"
                    )
                    reasons.append(make_reason(
                        "slow_brute_force", details, points
                    ))
                    reasons.append(make_reason(
                        "success_after_failures",
                        f"Успешный вход после медленной серии: {details}"
                    ))
                    related_ids.update(row[1] for row in attempts)
                    self.last_slow[user_id] = (timestamp, len(attempts), points)
                    attempts.clear()
                elif not success and fast_count < 5:
                    previous = self.last_slow.get(user_id)
                    should_alert = (
                        previous is None
                        or timestamp - previous[0] >= slow_window
                        or points > previous[2]
                        or len(attempts) >= previous[1] + 10
                    )
                    if should_alert:
                        details = (
                            f"{len(attempts)} ошибок за "
                            f"{duration.total_seconds() / 3600:.1f} ч., "
                            f"IP-адресов: {ip_count}"
                        )
                        reasons.append(make_reason(
                            "slow_brute_force", details, points
                        ))
                        related_ids.update(row[1] for row in attempts)
                        self.last_slow[user_id] = (timestamp, len(attempts), points)

        if success and not self.dynamic:
            attempts.clear()

        return reasons, related_ids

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
    # при ротации IP внутри подсети объединяем по подсети, иначе по IP
    if "password_spraying" in rule_ids:
        for reason in event["reasons"]:
            if (
                reason["rule_id"] == "password_spraying"
                and "в подсети " in reason.get("details", "")
            ):
                return (
                    "password_spraying",
                    get_subnet(event["ip_address"])
                )
        return (
            "password_spraying",
            event["ip_address"]
        )

    # Медленный перебор объединяем по аккаунту (включая разные IP)
    if "slow_brute_force" in rule_ids:
        return (
            "slow_brute_force",
            event["user_id"]
        )

    # Быстрый перебор паролей:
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

ALGORITHM_VERSION = "3.1.0"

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

        assessment = calculate_score(
            reasons,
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
    print("Событий с известной критичностью:",
          sum(e["impact_level"] is not None for e in events))
