"""Minimal offline evaluator for the Sigma rules in detections/sigma/.

Supports exactly what those rules use: field|contains (case-insensitive),
field|re (Python re.search, case-sensitive as in Sigma), lists as OR, and the
conditions "all of selection_*", "1 of selection_*", optionally followed by
"and not filter_x" / "and not 1 of filter_*".
It refuses anything else rather than silently mis-evaluating it.
"""
import email
import re

import yaml

FIELDS = ("From", "Subject", "Reply-To", "Authentication-Results", "Directionality")


def event_from_bytes(raw: bytes) -> dict:
    msg = email.message_from_bytes(raw)
    ev = {}
    for k in FIELDS:
        vals = msg.get_all(k)
        if vals:
            ev[k] = " ".join(" ".join(str(v) for v in vals).split())
    return ev


def _sel(sel, ev):
    for key, wanted in sel.items():
        field, _, mod = key.partition("|")
        wanted = wanted if isinstance(wanted, list) else [wanted]
        val = ev.get(field, "")
        if mod == "contains":
            ok = any(str(w).lower() in val.lower() for w in wanted)
        elif mod == "":
            ok = any(str(w).lower() == val.lower() for w in wanted)
        elif mod == "re":
            ok = any(re.search(str(w), val) for w in wanted)
        else:
            raise ValueError(f"unsupported modifier: {key}")
        if not ok:
            return False
    return True


COND = re.compile(r"(all|1) of selection_\*( and not (1 of filter_\*|filter_\w+))?")


def load(path):
    rule = yaml.safe_load(open(path))
    cond = rule["detection"]["condition"].strip()
    if not COND.fullmatch(cond):
        raise ValueError(f"unsupported condition: {cond}")
    return rule


def matches(rule, ev) -> bool:
    det = rule["detection"]
    cond = det["condition"].strip()
    sels = [v for k, v in det.items() if k.startswith("selection_")]
    hit = (all if cond.startswith("all") else any)(_sel(s, ev) for s in sels)
    if " and not " in cond:
        target = cond.split(" and not ", 1)[1]
        filts = ([v for k, v in det.items() if k.startswith("filter_")] if target.startswith("1 of")
                 else [det[target]])
        hit = hit and not any(_sel(f, ev) for f in filts)
    return hit
