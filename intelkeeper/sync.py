"""Keep one MISP event per feed equal to the feed: add, refresh, retire, reactivate."""
import uuid
from dataclasses import dataclass, field

from .feeds import FEEDS

NAMESPACE = uuid.UUID("6f0c1e0e-5c1f-4b43-9f0a-6a3f3f1f7f55")
RETIRED = "[retired] "
MIN_KEEP = 0.5   # refuse to retire if a feed loses more than half of its indicators
SMALL = 20       # ...unless it only had a few


@dataclass
class Plan:
    add: list = field(default_factory=list)
    update: list = field(default_factory=list)   # (uuid, changes)
    retired: int = 0
    held: int = 0


def event_uuid(feed):
    return str(uuid.uuid5(NAMESPACE, feed))


def attribute_uuid(feed, indicator):
    return str(uuid.uuid5(NAMESPACE, f"{feed}|{indicator.type}|{indicator.value}"))


def make_plan(feed, indicators, existing):
    """existing maps attribute uuid to {"to_ids": bool, "comment": str}."""
    plan, wanted = Plan(), {attribute_uuid(feed, i): i for i in indicators}
    for key, i in wanted.items():
        have = existing.get(key)
        if have is None:
            plan.add.append((key, i))
        elif have["comment"].startswith(RETIRED):
            plan.update.append((key, {"to_ids": i.detect, "comment": i.comment}))
        elif have["comment"] != i.comment:
            # The detection flag is left alone: an analyst may have switched off a false positive.
            plan.update.append((key, {"to_ids": have["to_ids"], "comment": i.comment}))
    active = {k for k, v in existing.items() if not v["comment"].startswith(RETIRED)}
    gone = active - wanted.keys()
    if len(active) > SMALL and len(gone) > len(active) * (1 - MIN_KEEP):
        plan.held = len(gone)   # looks like a broken feed; keep detecting and tell someone
    else:
        plan.retired = len(gone)
        # Retired values stay searchable for past incidents but stop raising alerts.
        plan.update += [(k, {"to_ids": False, "comment": RETIRED + existing[k]["comment"]}) for k in sorted(gone)]
    return plan


def apply(misp, feed, indicators):
    """Sync one feed. Returns the counts, with server-side refusals listed separately."""
    from pymisp import MISPAttribute, MISPEvent
    key = event_uuid(feed)
    if not misp.event_exists(key):
        event = MISPEvent()
        event.uuid, event.info = key, FEEDS[feed][0]
        event.distribution, event.threat_level_id, event.analysis = 0, 2, 2   # own organization only
        event.add_tag("tlp:clear")
        event.add_tag(f"intelkeeper:feed={feed}")
        check(misp.add_event(event))
    existing = {a["uuid"]: {"to_ids": bool(int(a["to_ids"])), "comment": a["comment"]}
                for a in check(misp.get_event(key))["Event"]["Attribute"]}
    plan = make_plan(feed, indicators, existing)
    new = []
    for attr_uuid, i in plan.add:
        a = MISPAttribute()
        a.from_dict(uuid=attr_uuid, type=i.type, value=i.value, comment=i.comment, to_ids=i.detect,
                    category="External analysis" if i.type == "vulnerability" else "Network activity")
        new.append(a)
    for start in range(0, len(new), 500):
        misp.add_attribute(key, new[start:start + 500], break_on_duplicate=False)
    for attr_uuid, changes in plan.update:
        a = MISPAttribute()
        a.from_dict(uuid=attr_uuid, **changes)
        check(misp.update_attribute(a, attr_uuid))
    # Count what the server really holds instead of trusting the requests.
    after = {a["uuid"] for a in check(misp.get_event(key))["Event"]["Attribute"]}
    added = sum(k in after for k, _ in plan.add)
    return {"added": added, "refused": len(plan.add) - added, "updated": len(plan.update) - plan.retired,
            "retired": plan.retired, "held": plan.held, "total": len(after)}


def check(response):
    if isinstance(response, dict) and "errors" in response:
        raise RuntimeError(f"MISP refused a request: {str(response['errors'])[:300]}")
    return response


def detections(misp):
    """Every indicator that MISP marks as safe to alert on."""
    found = check(misp.search(controller="attributes", to_ids=True, type_attribute=["url", "ip-dst"]))
    return [{"type": a["type"], "value": a["value"], "comment": a["comment"], "source": a["Event"]["info"]}
            for a in found["Attribute"]]
