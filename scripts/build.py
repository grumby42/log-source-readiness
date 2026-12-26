#!/usr/bin/env python3
"""Build the log source readiness data from Splunk Security Content and MITRE ATT&CK.

Usage: build.py --content <security_content checkout> --attack <enterprise-attack.json>
                --config config/sources.yml --out docs [--commit SHA --commit-date DATE]
Reads rule metadata only (no rule text is copied into the output).
"""
import argparse, collections, csv, datetime, glob, json, os, re, sys
import yaml

TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution",
                "persistence", "privilege-escalation", "stealth", "defense-impairment",
                "defense-evasion", "credential-access", "discovery", "lateral-movement",
                "collection", "command-and-control", "exfiltration", "impact"]
PREFIX = "LSRC"


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def split_sources(rule):
    out = set()
    for entry in rule.get("data_source") or []:
        for part in re.split(r"\s+AND\s+", str(entry)):
            out.add(part.strip())
    return out


def load_attack(path):
    with open(path, encoding="utf-8") as fh:
        objs = json.load(fh)["objects"]
    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), None)
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objs if o["type"] == "x-mitre-tactic"}
    tech = {}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        ext = [r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if not ext:
            continue
        tech[ext[0]] = {"name": o["name"],
                        "tactics": [k["phase_name"] for k in o.get("kill_chain_phases", [])],
                        "retired": bool(o.get("revoked") or o.get("x_mitre_deprecated"))}
    return version, tactics, tech


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--content", required=True)
    ap.add_argument("--attack", required=True)
    ap.add_argument("--config", default="config/sources.yml")
    ap.add_argument("--out", default="docs")
    ap.add_argument("--commit", default="")
    ap.add_argument("--commit-date", default="")
    ap.add_argument("--recent-days", type=int, default=14)
    a = ap.parse_args()

    now = datetime.datetime.now(datetime.timezone.utc)
    cfg = load_yaml(a.config)["sources"]
    attack_version, tactic_names, tech = load_attack(a.attack)

    all_rules, prod = [], []
    for f in sorted(glob.glob(os.path.join(a.content, "detections", "**", "*.yml"), recursive=True)):
        try:
            d = load_yaml(f)
        except Exception as exc:  # one bad file must not stop the build
            print(f"skip {f}: {exc}", file=sys.stderr)
            continue
        if not isinstance(d, dict):
            continue
        all_rules.append(d)
        if d.get("status") == "production":
            prod.append(d)
    if len(prod) < 500:
        sys.exit(f"Only {len(prod)} production rules found; refusing to publish. Check the checkout.")

    components = {}
    for f in glob.glob(os.path.join(a.content, "data_sources", "*.yml")):
        try:
            d = load_yaml(f)
        except Exception:
            continue
        if isinstance(d, dict) and d.get("name"):
            components[d["name"]] = d.get("mitre_components") or []

    cutoff = (now - datetime.timedelta(days=a.recent_days)).date().isoformat()
    unknown_ids = set()
    matched_names = set()
    rows = []
    for src in cfg:
        rx = re.compile(src["match"])
        rules = []
        names = set()
        for r in prod:
            hit = {s for s in split_sources(r) if rx.search(s)}
            if hit:
                rules.append(r)
                names |= hit
        matched_names |= names
        types = collections.Counter(r.get("type") for r in rules)
        tac = collections.Counter()
        techs = set()
        for r in rules:
            seen = set()
            for tid in r.get("mitre_attack_id") or []:
                techs.add(tid)
                info = tech.get(tid)
                if not info:
                    unknown_ids.add(tid)
                    continue
                seen.update(info["tactics"])
            for t in seen:
                tac[t] += 1
        comps = sorted({c for n in names for c in components.get(n, [])})
        cves = sorted({c for r in rules for c in (r.get("cve") or [])})
        recent = [r for r in rules if str(r.get("creation_date") or "") >= cutoff]
        recent_cve = sorted({c for r in recent for c in (r.get("cve") or [])})
        order = [t for t in TACTIC_ORDER if t in tac] + sorted(t for t in tac if t not in TACTIC_ORDER)
        rows.append({
            "id": src["id"], "priority": src["priority"], "name": src["name"],
            "environment": src["environment"], "turn_on": src["turn_on"], "verify": src["verify"],
            "why": src["why"], "volume": src["volume"],
            "rules": len(rules), "alert_grade": types.get("TTP", 0), "anomaly": types.get("Anomaly", 0),
            "hunting": types.get("Hunting", 0), "cve_rules": sum(1 for r in rules if r.get("cve")),
            "cves": cves, "techniques": len(techs),
            "tactics": [{"id": t, "name": tactic_names.get(t, t), "rules": tac[t]} for t in order],
            "data_components": comps, "splunk_sources": sorted(names),
            "new_rules": len(recent), "new_cves": recent_cve,
        })

    all_names = collections.Counter(s for r in prod for s in split_sources(r))
    unmapped = sorted(((n, c) for n, c in all_names.items() if n not in matched_names), key=lambda x: -x[1])
    all_tech = {t for r in prod for t in (r.get("mitre_attack_id") or [])}
    recent_all = [r for r in prod if str(r.get("creation_date") or "") >= cutoff]
    cve_all = sorted({str(c) for r in prod for c in (r.get("cve") or [])})
    cve_bad = [c for c in cve_all if not re.fullmatch(r"CVE-(1999|20[0-9]{2})-[0-9]{4,7}", c) or int(c[4:8]) > now.year]
    stamp = f"{PREFIX}-{now:%Y%m%d-%H%M}Z"
    data = {
        "build_id": stamp, "generated_utc": now.strftime("%Y-%m-%d %H:%M UTC"),
        "source": {"name": "Splunk Security Content", "url": "https://github.com/splunk/security_content",
                   "license": "Apache-2.0", "commit": a.commit[:7], "commit_date": a.commit_date},
        "attack_version": attack_version,
        "totals": {"rules_all": len(all_rules), "rules_production": len(prod),
                   "techniques": len(all_tech), "distinct_cves": len({c for r in prod for c in (r.get("cve") or [])}),
                   "retired_technique_ids": sorted(t for t in all_tech if tech.get(t, {}).get("retired")),
                   "unknown_technique_ids": sorted(unknown_ids),
                   "malformed_cve_ids": cve_bad},
        "recent": {"days": a.recent_days, "new_rules": len(recent_all),
                   "new_cves": sorted({c for r in recent_all for c in (r.get("cve") or [])})},
        "unmapped_sources": [{"name": n, "rules": c} for n, c in unmapped[:40]],
        "unmapped_source_count": len(unmapped),
        "sources": rows,
    }
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "data.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(a.out, "checklist.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([f"Build {stamp}", f"Generated {data['generated_utc']}", f"Source commit {a.commit[:7]} {a.commit_date}", f"ATT&CK v{attack_version}"])
        w.writerow(["Priority", "Log source", "Environment", "Status", "Rules unlocked", "What to turn on",
                    "How to verify", "Why it matters", "Alert-grade rules", "Anomaly rules", "Hunting rules",
                    "CVE-linked rules", "ATT&CK techniques", "ATT&CK tactics", "ATT&CK data components", "Log volume"])
        for r in rows:
            w.writerow([r["priority"], r["name"], r["environment"], "", r["rules"], r["turn_on"], r["verify"], r["why"],
                        r["alert_grade"], r["anomaly"], r["hunting"], r["cve_rules"], r["techniques"],
                        "; ".join(t["name"] for t in r["tactics"]), "; ".join(r["data_components"]), r["volume"]])
    for label, items in (("retired ATT&CK IDs", data["totals"]["retired_technique_ids"]),
                         ("unknown ATT&CK IDs", data["totals"]["unknown_technique_ids"]),
                         ("malformed CVE IDs", cve_bad)):
        if items:
            print(f"::warning::{len(items)} {label} upstream: {', '.join(items[:20])}")
    print(f"{stamp}: {len(prod)} production rules, {len(rows)} sources, {len(unmapped)} unmapped source names, ATT&CK v{attack_version}")


if __name__ == "__main__":
    main()
