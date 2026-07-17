"""
M2 - Correlation Engine
--------------------------------------------------
Takes the flat list of NormalizedEvents (from M1) and groups related events
across DIFFERENT sources into a single "Incident Cluster" - this is the
core value-add of the whole project. Anyone can call an LLM on one alert;
the hard, useful part is deciding WHICH events belong to the same story.

Correlation signals used (each adds a weighted score to a candidate link):
  1. Same user, within a rolling time window          -> strong signal
  2. Same host, within a rolling time window           -> strong signal
  3. IP overlap: an IP seen in one event (e.g. EDR's   -> very strong signal
     dst_ip) also appears in another event (e.g. SIEM's
     threat_intel indicator, or firewall dst_ip)
  4. Loose time proximity only (no shared entity)      -> weak/no signal, ignored

This is intentionally rule-based, not ML - in a real SOC this logic is
exactly what a detection engineer writes and tunes by hand. It's also
what makes the system's decisions explainable, which matters a lot when
the output feeds a human-approval gate later (M5).
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List
import sys, os

sys.path.append(os.path.dirname(__file__))
from normalize import load_all_normalized
from schema import NormalizedEvent

TIME_WINDOW_MINUTES = 30   # events within this window of each other are link candidates


@dataclass
class IncidentCluster:
    cluster_id: str
    events: List[NormalizedEvent] = field(default_factory=list)
    correlation_score: float = 0.0
    correlation_reasons: List[str] = field(default_factory=list)
    entities: dict = field(default_factory=lambda: {"users": set(), "hosts": set(), "ips": set()})

    def add(self, event: NormalizedEvent, reason: str, score: float):
        self.events.append(event)
        self.correlation_reasons.append(reason)
        self.correlation_score += score
        if event.user:
            self.entities["users"].add(event.user)
        if event.host:
            self.entities["hosts"].add(event.host)
        for ip in (event.src_ip, event.dst_ip):
            if ip:
                self.entities["ips"].add(ip)

    def summary_dict(self):
        return {
            "cluster_id": self.cluster_id,
            "num_events": len(self.events),
            "correlation_score": round(self.correlation_score, 1),
            "correlation_reasons": self.correlation_reasons,
            "users": sorted(self.entities["users"]),
            "hosts": sorted(self.entities["hosts"]),
            "ips": sorted(self.entities["ips"]),
            "sources_involved": sorted(set(e.source for e in self.events)),
            "start_time": min(e.timestamp for e in self.events),
            "end_time": max(e.timestamp for e in self.events),
        }


def _within_window(t1: str, t2: str, minutes=TIME_WINDOW_MINUTES) -> bool:
    d1, d2 = datetime.fromisoformat(t1), datetime.fromisoformat(t2)
    return abs((d1 - d2).total_seconds()) <= minutes * 60


def _all_ips(e: NormalizedEvent):
    ips = set()
    if e.src_ip: ips.add(e.src_ip)
    if e.dst_ip: ips.add(e.dst_ip)
    # threat_intel_match events store the IOC in raw["indicator"]
    if e.raw.get("indicator"): ips.add(e.raw["indicator"])
    if e.raw.get("resolved_ip"): ips.add(e.raw["resolved_ip"])
    return ips


def correlate(events: List[NormalizedEvent]) -> List[IncidentCluster]:
    """
    Union-find style greedy clustering: seed clusters from high-severity-hint
    events (these are the events worth investigating at all), then pull in
    any other event across ANY source that links via user, host, or IP
    overlap within the time window.
    """
    seeds = [e for e in events if e.severity_hint in ("high", "medium")]
    clusters: List[IncidentCluster] = []
    used_event_ids = set()

    for seed in seeds:
        if seed.event_id in used_event_ids:
            continue
        cluster = IncidentCluster(cluster_id=f"INC-{len(clusters)+1:03d}")
        cluster.add(seed, f"seed event ({seed.source}:{seed.event_type}, severity={seed.severity_hint})", score=1.0)
        used_event_ids.add(seed.event_id)

        # expand: scan ALL events (any source) for links to anything currently in cluster
        changed = True
        while changed:
            changed = False
            cluster_ips = set().union(*[_all_ips(e) for e in cluster.events]) if cluster.events else set()
            cluster_users = {e.user for e in cluster.events if e.user}
            cluster_hosts = {e.host for e in cluster.events if e.host}
            cluster_times = [e.timestamp for e in cluster.events]

            for cand in events:
                if cand.event_id in used_event_ids:
                    continue
                if cand.source == seed.source and cand.event_id == seed.event_id:
                    continue

                # must be within time window of AT LEAST one existing cluster event
                if not any(_within_window(cand.timestamp, t) for t in cluster_times):
                    continue

                reason, score = None, 0.0
                cand_ips = _all_ips(cand)

                if cand_ips & cluster_ips:
                    reason = f"IP overlap ({', '.join(cand_ips & cluster_ips)}) with {cand.source}:{cand.event_type}"
                    score = 3.0   # strongest signal - shared indicator/IP across sources
                elif cand.user and cand.user in cluster_users:
                    reason = f"same user ({cand.user}) linked via {cand.source}:{cand.event_type}"
                    score = 2.0
                elif cand.host and cand.host in cluster_hosts:
                    reason = f"same host ({cand.host}) linked via {cand.source}:{cand.event_type}"
                    score = 2.0

                if reason:
                    cluster.add(cand, reason, score)
                    used_event_ids.add(cand.event_id)
                    changed = True

        # only keep clusters that actually span more than one source - that's
        # the whole point (single-source alerts aren't "correlation", they're
        # just an alert; we want cross-tool incidents)
        if len(set(e.source for e in cluster.events)) >= 2:
            clusters.append(cluster)

    # sort by score descending - most correlated / highest-confidence incident first
    clusters.sort(key=lambda c: c.correlation_score, reverse=True)
    return clusters


if __name__ == "__main__":
    events = load_all_normalized()
    clusters = correlate(events)
    print(f"Found {len(clusters)} cross-source incident cluster(s) from {len(events)} total events\n")
    for c in clusters:
        s = c.summary_dict()
        print(f"=== {s['cluster_id']} | score={s['correlation_score']} | "
              f"{s['num_events']} events across sources={s['sources_involved']} ===")
        print(f"  Users: {s['users']}  Hosts: {s['hosts']}  IPs: {s['ips']}")
        print(f"  Time span: {s['start_time']} -> {s['end_time']}")
        print("  Chain of evidence:")
        for e, reason in zip(c.events, c.correlation_reasons):
            print(f"    [{e.timestamp}] ({e.source}:{e.event_type}) -- {reason}")
        print()
