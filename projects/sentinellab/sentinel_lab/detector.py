"""Explainable, deterministic security event risk scoring (standard library only)."""
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from math import log2


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    actor: str
    ip: str
    action: str
    status: str

    @classmethod
    def parse(cls, data):
        names = ("timestamp", "actor", "ip", "action", "status")
        if not isinstance(data, dict) or any(not isinstance(data.get(k), str) or not data[k].strip() for k in names):
            raise ValueError("Expected nonempty strings: " + ", ".join(names))
        date = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
        if date.tzinfo is None:
            raise ValueError("Timestamp must include a timezone")
        ip_address(data["ip"])
        return cls(date.astimezone(timezone.utc), data["actor"], data["ip"], data["action"].lower(), data["status"].lower())


@dataclass(frozen=True)
class Finding:
    actor: str
    ip: str
    score: int
    severity: str
    reasons: tuple
    evidence: dict

    def as_json(self):
        result = asdict(self)
        result["reasons"] = list(self.reasons)
        return result


def entropy(actions):
    counts = Counter(actions)
    count = sum(counts.values())
    return -sum((n / count) * log2(n / count) for n in counts.values()) if count else 0.0


def analyze(events, window_minutes=10, failure_threshold=5):
    """Return explainable actor/IP window findings, ordered by risk.

    Pure defensive analysis; not a trained or validated ML classifier.
    """
    if window_minutes <= 0 or failure_threshold <= 0:
        raise ValueError("Window and failure threshold must be positive")
    parsed = sorted((Event.parse(item) for item in events), key=lambda x: x.timestamp)
    actors = defaultdict(set)
    groups = defaultdict(list)
    for event in parsed:
        actors[event.actor].add(event.ip)
        bucket = int(event.timestamp.timestamp()) // (window_minutes * 60)
        groups[(event.actor, event.ip, bucket)].append(event)

    findings = []
    for (actor, ip, bucket), rows in groups.items():
        failures = sum(row.action == "login" and row.status == "failure" for row in rows)
        success_after_failure = any(
            success.action == "login" and success.status == "success"
            and any(f.action == "login" and f.status == "failure" and f.timestamp <= success.timestamp for f in rows)
            for success in rows
        )
        actions = len({row.action for row in rows})
        score, reasons = 0, []
        if failures >= failure_threshold:
            score += min(55, 35 + 5 * (failures - failure_threshold))
            reasons.append(f"{failures} failed logins within {window_minutes} minutes")
        if failures >= 2 and success_after_failure:
            score += 25
            reasons.append("Successful login followed repeated failures")
        if len(actors[actor]) > 1 and (failures >= 2 or success_after_failure):
            score += 10
            reasons.append("Actor used multiple source IPs in the dataset")
        if actions >= 4 and entropy(row.action for row in rows) >= 1.5:
            score += 15
            reasons.append("Diverse actions within one activity window")
        score = min(100, score)
        if score < 25:
            continue
        severity = "high" if score >= 70 else "medium" if score >= 45 else "low"
        evidence = {
            "window_start_utc": datetime.fromtimestamp(bucket * window_minutes * 60, timezone.utc).isoformat(),
            "events": len(rows),
            "failed_logins": failures,
            "distinct_actions": actions,
        }
        findings.append(Finding(actor, ip, score, severity, tuple(reasons), evidence))
    return [
        finding.as_json()
        for finding in sorted(findings, key=lambda x: (-x.score, x.actor, x.ip, x.evidence["window_start_utc"]))
    ]
