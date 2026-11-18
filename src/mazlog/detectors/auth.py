"""Detectors for auth/syslog events (sshd, sudo, su, kernel)."""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from .. import governance as g
from .base import Context, Param, clusters, detector, max_in_window, message_template

WINDOW_MAX = 86400


@detector(
    Param("threshold", "int", "Failures", "Failed logins from the same IP inside the window.", 2, 100000),
    Param("window_s", "int", "Window (s)", "Sliding window for counting failures; also the longest delay before a "
          "success counts as the attack succeeding.", 1, WINDOW_MAX),
)
def ssh_failure_burst(ctx: Context, rule, p: dict) -> list[dict]:
    win, thr = p["window_s"], p["threshold"]
    by_ip: dict[str, list[dict]] = defaultdict(list)
    successes: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.timed:
        if e["event_type"] == "auth_failure" and e["source_ip"]:
            by_ip[e["source_ip"]].append(e)
        elif e["event_type"] == "auth_success" and e["source_ip"]:
            successes[e["source_ip"]].append(e)
    out = []
    for ip, fails in by_ip.items():
        for cl in clusters(fails, win):
            peak = max_in_window(cl, win)
            if peak < thr:
                continue
            start, end = cl[0]["epoch"], cl[-1]["epoch"]
            ok = [x for x in successes.get(ip, []) if start <= x["epoch"] <= end + win]
            users = {e["user"] for e in cl}
            span = int(end - start)
            if ok:
                won = ok[0]
                out.append(ctx.finding(
                    rule, category="Brute Force", domain=g.SECURITY, tier=g.CONFIRMED,
                    mitre=["T1110.001", "T1078"], evs=cl, extra_evidence=[won], total=len(cl) + 1,
                    description=f"{len(cl)} failed SSH logins from {ip} in {span}s (peak {peak} in {win}s) "
                                f"followed by a successful login as '{won['user']}'.",
                    ips=[ip], users=users | {won["user"]}))
            else:
                out.append(ctx.finding(
                    rule, category="Brute Force", domain=g.SECURITY, tier=g.CONTAINED,
                    mitre=["T1110.001"], evs=cl, total=len(cl),
                    description=f"{len(cl)} failed SSH logins from {ip} in {span}s (peak {peak} in {win}s), "
                                f"no successful login: attack contained.",
                    ips=[ip], users=users))
    return out


@detector(
    Param("min_failures", "int", "Failures before sudo", "How many failed authentications (SSH or sudo) count as "
          "'several'.", 1, 1000),
    Param("window_s", "int", "Window (s)", "Failures must happen within this time before the successful sudo.",
          1, WINDOW_MAX),
)
def sudo_after_failures(ctx: Context, rule, p: dict) -> list[dict]:
    win, need = p["window_s"], p["min_failures"]
    fail_types = {"auth_failure", "sudo_auth_failure", "sudo_failure"}
    timed = ctx.timed
    out = []
    last_fired: dict[str, float] = {}
    for e in timed:
        if e["event_type"] != "sudo_success" or not e["user"]:
            continue
        u, t = e["user"], e["epoch"]
        if u in last_fired and t - last_fired[u] <= win:
            continue
        prior = [x for x in timed if x["user"] == u and x["event_type"] in fail_types and t - win <= x["epoch"] <= t]
        n_auth = sum(1 for x in prior if x["event_type"] == "auth_failure")
        n_pam = sum(1 for x in prior if x["event_type"] == "sudo_auth_failure")
        n_sudo = sum(x["extra"].get("attempts", 1) for x in prior if x["event_type"] == "sudo_failure")
        count = n_auth + max(n_pam, n_sudo)
        if count < need:
            continue
        last_fired[u] = t
        cmd = e["extra"].get("command", "")
        target = e["extra"].get("target_user", "root")
        # evidence: the most recent failures plus the sudo line itself
        cap = ctx.max_evidence
        out.append(ctx.finding(
            rule, category="Privilege Escalation", domain=g.SECURITY,
            tier=g.CONFIRMED, mitre=["T1548.003"], evs=prior[-(cap - 1):] if cap > 1 else [],
            extra_evidence=[e], total=len(prior) + 1,
            description=f"User '{u}' ran sudo as '{target}' ({cmd}) after {count} failed "
                        f"authentication(s) in the previous {win}s.",
            ips={x["source_ip"] for x in prior}, users=[u]))
    return out


@detector(
    Param("accounts", "list[str]", "Service accounts", "Accounts that should never open an interactive session."),
    Param("uid_max", "int", "System UID limit", "su sessions opened by a UID from 1 up to this value also count "
          "(Linux system accounts). 0 = off.", 0, 65535),
    Param("window_s", "int", "Follow-up window (s)", "Sudo by the target user within this time after the su is "
          "part of the same finding.", 1, 604800),
)
def service_account_session(ctx: Context, rule, p: dict) -> list[dict]:
    accounts, uid_max, win = set(p["accounts"]), p["uid_max"], p["window_s"]
    timed = ctx.timed

    def is_service(e: dict) -> bool:
        uid = e["extra"].get("uid")
        return (e["user"] in accounts) or (uid is not None and 0 < uid <= uid_max)

    starts = [e for e in timed if e["event_type"] in ("su_success", "sudo_success") and is_service(e)]
    out = []
    used: set[int] = set()
    for e in starts:
        if e["line"] in used:
            continue
        target = e["extra"].get("target_user") or "root"
        # the su lines of the same switch (Debian logs two) and the target's sudo commands afterwards
        same = [x for x in starts if x["line"] not in used and x["extra"].get("target_user") == target
                and 0 <= x["epoch"] - e["epoch"] <= 5]
        used |= {x["line"] for x in same}
        actor = next((x["user"] for x in same if x["user"]), None) or f"uid={e['extra'].get('uid')}"
        follow = [x for x in timed if x["event_type"] == "sudo_success" and x["user"] == target
                  and 0 <= x["epoch"] - e["epoch"] <= win] if e["event_type"] == "su_success" else []
        how = "ran sudo as" if e["event_type"] == "sudo_success" else "switched (su) to"
        desc = f"Service account '{actor}' {how} '{target}'"
        if follow:
            cmds = list(dict.fromkeys(x["extra"].get("command", "") for x in follow))
            desc += (f"; then '{target}' ran {len(follow)} sudo command(s) as "
                     f"{sorted({x['extra'].get('target_user', 'root') for x in follow})}: " + "; ".join(c[:60] for c in cmds[:4]))
        out.append(ctx.finding(
            rule, category="Privilege Escalation", domain=g.SECURITY, tier=g.CONFIRMED,
            mitre=["T1078", "T1548.003"] if follow or e["event_type"] == "sudo_success" else ["T1078"],
            evs=same + follow, description=desc + ".",
            ips=[x["source_ip"] for x in same], users=[actor if not actor.startswith("uid=") else None, target]))
    return out


def _logins(ctx: Context) -> list[dict]:
    return [e for e in ctx.timed if e["event_type"] == "auth_success"]


def _check_hours(p: dict) -> str | None:
    return None if p["start"] < p["end"] else "start must be before end"


@detector(
    Param("start", "time", "Business hours start"),
    Param("end", "time", "Business hours end"),
    Param("weekdays", "list[int]", "Business days", "0 = Monday ... 6 = Sunday.", 0, 6),
    check=_check_hours,
)
def login_outside_hours(ctx: Context, rule, p: dict) -> list[dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in _logins(ctx):
        if e["weekday"] not in p["weekdays"] or not (p["start"] <= e["local_time"] < p["end"]):
            groups[(e["user"], e["source_ip"])].append(e)
    return [ctx.finding(
        rule, category="Out-of-hours Access", domain=g.SECURITY, tier=g.SUSPICIOUS,
        mitre=["T1078"], evs=evs,
        description=f"{len(evs)} successful login(s) as '{u}' from {ip} outside business hours "
                    f"({p['start']}-{p['end']}, days {p['weekdays']}).",
        ips=[ip], users=[u]) for (u, ip), evs in groups.items()]


@detector(
    Param("allowlist", "list[cidr]", "Known IPs / CIDRs", "e.g. 10.0.0.0/8, 192.168.1.10. The rule is inactive "
          "while the list is empty."),
)
def login_outside_allowlist(ctx: Context, rule, p: dict) -> list[dict]:
    if not p["allowlist"]:
        return []
    nets = [ipaddress.ip_network(n, strict=False) for n in p["allowlist"]]
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in _logins(ctx):
        try:
            addr = ipaddress.ip_address(e["source_ip"])
        except ValueError:
            continue
        if not any(addr in n for n in nets):
            groups[(e["user"], e["source_ip"])].append(e)
    return [ctx.finding(
        rule, category="Unknown Source", domain=g.SECURITY, tier=g.SUSPICIOUS,
        mitre=["T1078"], evs=evs,
        description=f"{len(evs)} successful login(s) as '{u}' from {ip}, which is not in the allowlist.",
        ips=[ip], users=[u]) for (u, ip), evs in groups.items()]


@detector()
def crash_event(ctx: Context, rule, p: dict) -> list[dict]:
    """Segfaults, kernel panics and OOM kills, as classified by the parser."""
    crashes: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.events:
        if e["event_type"] == "crash":
            crashes[message_template(e["message"])].append(e)
    return [ctx.finding(
        rule, category="Crash", domain=g.APPLICATION, tier=g.EXPLICIT, mitre=[],
        severity="CRITICAL", evs=evs,
        description=f"{len(evs)} process crash(es): {evs[0]['message'][:140]}",
        ips=[e["source_ip"] for e in evs]) for evs in crashes.values()]
