#!/usr/bin/env python3
"""Build the log source readiness data from Splunk Security Content, Sigma, CISA KEV and MITRE ATT&CK.

Usage: build.py --content <security_content checkout> --attack <enterprise-attack.json>
                [--sigma <sigma checkout>] [--kev <known_exploited_vulnerabilities.json>]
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


SIGMA_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting")


def event_ids(node, out):
    """Collect EventID values anywhere inside a Sigma detection block."""
    if isinstance(node, dict):
        for k, v in node.items():
            if str(k).split("|")[0] == "EventID":
                for x in (v if isinstance(v, list) else [v]):
                    try:
                        out.add(int(x))
                    except (TypeError, ValueError):
                        pass
            else:
                event_ids(v, out)
    elif isinstance(node, list):
        for x in node:
            event_ids(x, out)


def sigma_fields(det):
    """Field names a Sigma rule's detection section reads (modifiers stripped)."""
    out = set()
    if not isinstance(det, dict):
        return out
    for key, val in det.items():
        if key in ("condition", "timeframe"):
            continue
        for item in (val if isinstance(val, list) else [val]):
            if isinstance(item, dict):
                for k in item:
                    name = str(k).split("|")[0].strip()
                    if name and name != "EventID":
                        out.add(name)
    return out


def splunk_fields(rule):
    """Data model fields a Splunk rule filters on (its WHERE clause), for rules that query a data model."""
    s = str(rule.get("search") or "")
    sets = {m.group(2) or m.group(1) for m in re.finditer(r"datamodel\s*=\s*([A-Za-z_]+)(?:\.([A-Za-z_]+))?", s)}
    out = set()
    seg = re.search(r"(?is)\bwhere\b(.*?)\bby\b", s)
    if not seg:
        return out
    s = seg.group(1)
    for ds in sets:
        for m in re.finditer(r"\b" + re.escape(ds) + r"\.([a-z_][A-Za-z0-9_]*)", s):
            out.add(ds + "." + m.group(1))
    return out


def top_fields(sets, n=8):
    cnt = collections.Counter(f for s in sets for f in s)
    return [[f, k] for f, k in sorted(cnt.items(), key=lambda x: (-x[1], x[0]))[:n]]


def load_sentinel(path):
    """Microsoft Sentinel analytic rules: one entry per distinct rule id."""
    files = sorted(glob.glob(os.path.join(path, "Detections", "**", "*.yaml"), recursive=True)
                   + glob.glob(os.path.join(path, "Solutions", "*", "Analytic Rules", "**", "*.yaml"), recursive=True))
    seen, names, rules = set(), set(), []
    for f in files:
        try:
            with open(f, encoding="utf-8-sig") as fh:
                d = yaml.safe_load(fh)
        except Exception:
            continue
        if not isinstance(d, dict) or "query" not in d or "id" not in d or d["id"] in seen:
            continue
        nm = " ".join(str(d.get("name") or "").split()).lower()
        if nm and nm in names:
            continue  # the same rule published under two ids
        names.add(nm)
        seen.add(d["id"])
        q = str(d.get("query") or "")
        ids = {int(x) for x in re.findall(r"EventID\s*(?:==|=~)\s*\"?(\d{1,5})", q)}
        for grp in re.findall(r"EventID\s+in~?\s*\(([^)]*)\)", q):
            ids |= {int(x) for x in re.findall(r"\d{1,5}", grp)}
        rules.append({"name": str(d.get("name") or "").strip() or os.path.splitext(os.path.basename(f))[0], "path": os.path.relpath(f, path).replace(os.sep, "/"),
                      "severity": str(d.get("severity") or "").capitalize(),
                      "tables": {str(t) for cn in (d.get("requiredDataConnectors") or []) if isinstance(cn, dict) for t in (cn.get("dataTypes") or [])},
                      "event_ids": ids, "sysmon": "microsoft-windows-sysmon" in q.lower(),
                      "cve_mention": bool(re.search(r"CVE-\d{4}-\d{4,7}", str(d.get("name")) + " " + str(d.get("description")))),
                      "techniques": {m.group(0).upper() for t in (d.get("relevantTechniques") or []) for m in [re.fullmatch(r"[Tt]\d{4}(?:\.\d{3})?", str(t).strip())] if m},
                      "vendors": set(re.findall(r"DeviceVendor\s*(?:==|=~)\s*\"([^\"]+)\"", q)), "i": len(rules)})
    return rules


def sentinel_match(rule, m, event_tables):
    if rule["tables"] & set(m.get("tables") or []):
        return True
    if any(t.startswith(p) for t in rule["tables"] for p in (m.get("table_prefixes") or [])):
        return True
    if "CommonSecurityLog" in rule["tables"] and rule["vendors"] & set(m.get("vendors") or []):
        return True
    if rule["tables"] & event_tables:
        if rule["sysmon"]:
            return bool(rule["event_ids"] & set(m.get("sysmon_ids") or []))
        return bool(rule["event_ids"] & set(m.get("event_ids") or []))
    return False


def load_sigma(path):
    rules = []
    for d in SIGMA_DIRS:
        for f in sorted(glob.glob(os.path.join(path, d, "**", "*.yml"), recursive=True)):
            try:
                r = load_yaml(f)
            except Exception as exc:
                print(f"skip {f}: {exc}", file=sys.stderr)
                continue
            if not isinstance(r, dict) or "detection" not in r:
                continue
            ls = r.get("logsource") or {}
            ids = set()
            event_ids(r.get("detection"), ids)
            techs = set()
            cves = set()
            for t in r.get("tags") or []:
                m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(t).lower())
                if m:
                    techs.add(m.group(1).upper())
                m = re.fullmatch(r"cve\.(\d{4})[-.](\d{4,7})", str(t).lower())
                if m:
                    cves.add(f"CVE-{m.group(1)}-{m.group(2)}")
            rules.append({"title": str(r.get("title") or ""), "path": os.path.relpath(f, path).replace(os.sep, "/"),
                          "product": ls.get("product"), "category": ls.get("category"), "service": ls.get("service"),
                          "level": str(r.get("level") or "").lower(), "event_ids": ids, "techniques": techs, "cves": cves, "i": len(rules),
                          "date": str(r.get("date") or ""), "fields": sigma_fields(r.get("detection"))})
    return rules


def sigma_match(rule, matchers):
    for m in matchers or []:
        if all(rule.get(k) == m[k] for k in ("product", "category", "service") if k in m):
            if "event_ids" not in m or rule["event_ids"] & set(m["event_ids"]):
                return True
    return False


def check_expiry(src):
    e = src.get("expiry") or {"kind": "unknown", "label": "Not checked"}
    if e.get("kind") not in ("size", "days", "rotation", "collector", "unknown") or not e.get("label"):
        sys.exit("Row %s has an invalid expiry entry" % src.get("id"))
    if e["kind"] == "days" and not isinstance(e.get("days"), int):
        sys.exit("Row %s: expiry kind 'days' needs a whole number of days" % src.get("id"))
    return e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--content", required=True)
    ap.add_argument("--attack", required=True)
    ap.add_argument("--config", default="config/sources.yml")
    ap.add_argument("--packs", default="config/packs.yml")
    ap.add_argument("--frameworks", default="config/frameworks.yml")
    ap.add_argument("--retention", default="config/retention.yml")
    ap.add_argument("--out", default="docs")
    ap.add_argument("--sigma", default="")
    ap.add_argument("--sigma-commit", default="")
    ap.add_argument("--sigma-date", default="")
    ap.add_argument("--kev", default="")
    ap.add_argument("--sentinel", default="")
    ap.add_argument("--sentinel-commit", default="")
    ap.add_argument("--sentinel-date", default="")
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
        d["_path"] = os.path.relpath(f, a.content).replace(os.sep, "/")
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

    sigma_rules = load_sigma(a.sigma) if a.sigma else []
    if a.sigma and len(sigma_rules) < 500:
        sys.exit(f"Only {len(sigma_rules)} Sigma rules found; refusing to publish. Check the checkout.")
    sigma_retired = set()
    for sr in sigma_rules:  # keep only technique IDs that are current in this ATT&CK version
        bad = {t for t in sr["techniques"] if t not in tech or tech[t]["retired"]}
        sigma_retired |= bad
        sr["techniques"] -= bad
    for i, r in enumerate(prod):
        r["_i"] = i
    cve_index = collections.defaultdict(lambda: {"s": set(), "g": set()})
    for r in prod:
        for c in r.get("cve") or []:
            cve_index[str(c)]["s"].add(r["_i"])
    for sr in sigma_rules:
        for c in sr["cves"]:
            cve_index[c]["g"].add(sr["i"])

    def exploited_entry(c):
        k = kev[c]
        return exploited.setdefault(c, {"cve": c, "nvd": "https://nvd.nist.gov/vuln/detail/" + c, "advisory": kev_links(k),
                                        "due": k.get("dueDate"), "vendor": k.get("vendorProject"), "product": k.get("product"),
                                        "added": k.get("dateAdded"), "ransomware": k.get("knownRansomwareCampaignUse"),
                                        "sources": []})
    sigma_used = [False] * len(sigma_rules)
    kev, kev_meta = {}, {}
    if a.kev:
        with open(a.kev, encoding="utf-8") as fh:
            kd = json.load(fh)
        kev = {v["cveID"]: v for v in kd.get("vulnerabilities", [])}
        kev_meta = {"version": kd.get("catalogVersion"), "count": len(kev)}
        if len(kev) < 500:
            sys.exit(f"Only {len(kev)} KEV entries found; refusing to publish.")
    exploited = {}
    rule_index = {}

    def kev_links(k):
        urls = re.findall(r"https://[^\s;]+", k.get("notes") or "")
        adv = [u for u in urls if "nvd.nist.gov" not in u and "cisa.gov" not in u]
        return adv[0] if adv else ""

    fw = load_yaml(a.frameworks) if os.path.exists(a.frameworks) else {"references": {}, "rows": {}, "all_rows": {}}
    row_ids = {s["id"] for s in cfg}
    for src_ in cfg:
        v = src_.get("verification")
        if v and v.get("status") not in ("checked", "partly"):
            sys.exit(f"sources.yml: {src_['id']} has an invalid verification status")
        if v and not v.get("sources"):
            sys.exit(f"sources.yml: {src_['id']} is marked verified without sources")
    for kind, m in (fw.get("rows") or {}).items():
        for ref, ids in m.items():
            if ref not in fw["references"].get(kind, {}):
                sys.exit(f"frameworks.yml: {kind} {ref} has no reference title")
            bad = set(ids) - row_ids
            if bad:
                sys.exit(f"frameworks.yml: unknown row ids {sorted(bad)}")

    def refs_for(kind, rid):
        out = list((fw.get("all_rows") or {}).get(kind, []))
        out += [ref for ref, ids in (fw.get("rows") or {}).get(kind, {}).items() if rid in ids]
        return [{"id": r, "title": fw["references"][kind][r]} for r in out]

    story_cat = {}
    for f in glob.glob(os.path.join(a.content, "stories", "*.yml")):
        try:
            d = load_yaml(f)
        except Exception:
            continue
        if isinstance(d, dict) and d.get("name"):
            story_cat[d["name"]] = d.get("category") or []
    rule_rows = collections.defaultdict(list)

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
        for r in rules:
            rule_rows[id(r)].append(len(rows))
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
        srules = []
        for i, sr in enumerate(sigma_rules):
            if sigma_match(sr, src.get("sigma")):
                srules.append(sr)
                sigma_used[i] = True
        stechs = {t for sr in srules for t in sr["techniques"]}
        cves = sorted(set(cves) | {c for sr in srules for c in sr["cves"]})
        row_kev = []
        for c in cves:
            if c in kev:
                row_kev.append(c)
                exploited_entry(c)["sources"].append(src["name"])
        rule_index[src["id"]] = {"s": sorted(r["_i"] for r in rules), "g": sorted(sr["i"] for sr in srules)}
        order = [t for t in TACTIC_ORDER if t in tac] + sorted(t for t in tac if t not in TACTIC_ORDER)
        rows.append({
            "id": src["id"], "priority": src["priority"], "name": src["name"],
            "environment": src["environment"], "turn_on": src["turn_on"], "verify": src["verify"],
            "why": src["why"], "volume": src["volume"],
            "effort": src.get("effort", ""), "cost": src.get("cost", ""), "investigate": src.get("investigate", ""),
            "starter": bool(src.get("starter")),
            "retention": src.get("retention", ""),
            "expiry": check_expiry(src),
            "verification": src.get("verification") or {"status": "not", "date": "", "confirmed": "", "not_confirmed": "", "sources": []},
            "cis": refs_for("cis", src["id"]), "csf": refs_for("csf", src["id"]),
            "sigma_rules": len(srules),
            "sigma_high": sum(1 for sr in srules if sr["level"] in ("high", "critical")),
            "sigma_new": sum(1 for sr in srules if sr["date"].replace("/", "-") >= cutoff),
            "techniques_all": len(techs | stechs),
            "kev_cves": sorted(row_kev, key=lambda c: kev[c].get("dateAdded") or "", reverse=True),
            "rules": len(rules), "alert_grade": types.get("TTP", 0), "anomaly": types.get("Anomaly", 0),
            "hunting": types.get("Hunting", 0), "cve_rules": sum(1 for r in rules if r.get("cve")),
            "cves": cves, "techniques": len(techs),
            "tactics": [{"id": t, "name": tactic_names.get(t, t), "rules": tac[t]} for t in order],
            "data_components": comps, "splunk_sources": sorted(names),
            "new_rules": len(recent), "new_cves": recent_cve,
            "fields": {"sigma": top_fields([sr["fields"] for sr in srules]), "sigma_rules": sum(1 for sr in srules if sr["fields"]),
                       "splunk": top_fields([f for f in (splunk_fields(r) for r in rules) if f]),
                       "splunk_rules": sum(1 for r in rules if splunk_fields(r))},
        })

    all_names = collections.Counter(s for r in prod for s in split_sources(r))
    unmapped = sorted(((n, c) for n, c in all_names.items() if n not in matched_names), key=lambda x: -x[1])
    all_tech = {t for r in prod for t in (r.get("mitre_attack_id") or [])}
    recent_all = [r for r in prod if str(r.get("creation_date") or "") >= cutoff]
    cve_all = sorted({str(c) for r in prod for c in (r.get("cve") or [])})
    cve_bad = [c for c in cve_all if not re.fullmatch(r"CVE-(1999|20[0-9]{2})-[0-9]{4,7}", c) or int(c[4:8]) > now.year]
    starter_idx = {i for i, r in enumerate(rows) if r["starter"]}

    def summarise(rule_list):
        per = collections.Counter()
        alert = collections.Counter()
        for r in rule_list:
            for i in rule_rows.get(id(r), []):
                per[i] += 1
                if r.get("type") == "TTP":
                    alert[i] += 1
        return {"rules": len(rule_list),
                "alert_grade": sum(1 for r in rule_list if r.get("type") == "TTP"),
                "starter_rules": sum(1 for r in rule_list if starter_idx & set(rule_rows.get(id(r), []))),
                "no_row": sum(1 for r in rule_list if not rule_rows.get(id(r))),
                "kev_cves": sorted({c for r in rule_list for c in (r.get("cve") or []) if c in kev}),
                "sources": [[i, n, alert[i]] for i, n in per.most_common()],
                "_idx": sorted(r["_i"] for r in rule_list)}

    by_story = collections.defaultdict(list)
    for r in prod:
        for st in r.get("analytic_story") or []:
            by_story[st].append(r)
    stories = []
    for name in sorted(by_story, key=str.lower):
        e = summarise(by_story[name])
        e.update(name=name, category=story_cat.get(name, []))
        stories.append(e)

    packs = []
    for pk in (load_yaml(a.packs).get("packs") if os.path.exists(a.packs) else []):
        if pk.get("stories"):
            missing = [n for n in pk["stories"] if n not in by_story]
            if missing:
                print(f"::warning::pack {pk['id']}: story names not found upstream: {', '.join(missing)}")
            names = [n for n in pk["stories"] if n in by_story]
            sel = {id(r): r for n in names for r in by_story[n]}
            basis = "Rules Splunk assigned to these analytic stories: " + "; ".join(names)
        elif pk.get("story_regex"):
            rx = re.compile(pk["story_regex"])
            names = sorted(n for n in by_story if rx.search(n))
            sel = {id(r): r for n in names for r in by_story[n]}
            basis = f"Rules Splunk assigned to the {len(names)} analytic stories whose name contains the pack keyword: " + "; ".join(names)
        else:
            want = set(pk.get("techniques") or [])
            sel = {id(r): r for r in prod if want & set(r.get("mitre_attack_id") or [])}
            basis = "Rules Splunk mapped to ATT&CK technique " + ", ".join(
                f"{t} ({tech[t]['name']})" if t in tech else t for t in sorted(want))
        e = summarise(list(sel.values()))
        e.update(id=pk["id"], name=pk["name"], basis=basis)
        packs.append(e)

    for c in cve_index:
        if c in kev:
            exploited_entry(c)
    exploited_list = sorted(exploited.values(), key=lambda e: (e["added"] or "", e["cve"]), reverse=True)
    for e in exploited_list:
        e["splunk_rules"] = len(cve_index[e["cve"]]["s"])
        e["sigma_rules"] = len(cve_index[e["cve"]]["g"])
        e["rules"] = e["splunk_rules"] + e["sigma_rules"]
    pack_index = {p_["id"]: p_.pop("_idx") for p_ in packs}
    story_index = {s_["name"]: s_.pop("_idx") for s_ in stories}
    sig_unmapped = collections.Counter(
        " / ".join(str(x) for x in (sr["product"], sr["category"], sr["service"]) if x)
        for i, sr in enumerate(sigma_rules) if not sigma_used[i])
    sig_tech = {t for sr in sigma_rules for t in sr["techniques"]}
    stamp = f"{PREFIX}-{now:%Y%m%d-%H%M}Z"
    data = {
        "build_id": stamp, "generated_utc": now.strftime("%Y-%m-%d %H:%M UTC"),
        "source": {"name": "Splunk Security Content", "url": "https://github.com/splunk/security_content",
                   "license": "Apache-2.0", "commit": a.commit[:7], "commit_date": a.commit_date},
        "libraries": [
            {"name": "Splunk Security Content", "url": "https://github.com/splunk/security_content", "license": "Apache-2.0",
             "commit": a.commit[:7], "commit_date": a.commit_date, "rules": len(prod)},
        ] + ([{"name": "Sigma", "url": "https://github.com/SigmaHQ/sigma", "license": "Detection Rule License 1.1",
               "commit": a.sigma_commit[:7], "commit_date": a.sigma_date, "rules": len(sigma_rules)}] if sigma_rules else []),
        "packs": packs,
        "stories": stories,
        "frameworks": {"cis": "CIS Controls v8.1", "csf": "NIST CSF 2.0"},
        "kev": kev_meta,
        "exploited": exploited_list,
        "sigma": {"rules": len(sigma_rules), "mapped": sum(sigma_used), "techniques": len(sig_tech), "retired_or_unknown_technique_ids": len(sigma_retired),
                  "unmapped": [{"logsource": n, "rules": c} for n, c in sig_unmapped.most_common(15)]},
        "attack_version": attack_version,
        "totals": {"rules_all": len(all_rules), "rules_production": len(prod),
                   "techniques": len(all_tech), "techniques_all": len(all_tech | sig_tech), "distinct_cves": len(cve_index),
                   "retired_technique_ids": sorted(t for t in all_tech if tech.get(t, {}).get("retired")),
                   "unknown_technique_ids": sorted(unknown_ids),
                   "malformed_cve_ids": cve_bad},
        "recent": {"days": a.recent_days, "new_rules": len(recent_all),
                   "new_cves": sorted({c for r in recent_all for c in (r.get("cve") or [])})},
        "unmapped_sources": [{"name": n, "rules": c} for n, c in unmapped[:40]],
        "unmapped_source_count": len(unmapped),
        "sources": rows,
    }
    sent_rules = load_sentinel(a.sentinel) if a.sentinel else []
    if a.sentinel and len(sent_rules) < 500:
        sys.exit(f"Only {len(sent_rules)} Sentinel rules found; refusing to publish. Check the checkout.")
    if sent_rules:
        smap = load_yaml(os.path.join(os.path.dirname(a.config), "sentinel.yml"))
        known = {row["id"] for row in rows}
        bad = [k for k in smap["rows"] if k not in known]
        if bad:
            sys.exit(f"sentinel.yml names unknown row ids: {bad}")
        ev_tables = set(smap.get("tables_event") or [])
        table_row, prefixes, vendor_row = {}, [], {}
        for rid, mm in smap["rows"].items():
            for t in mm.get("tables") or []:
                table_row[t] = rid
            prefixes += [(p, rid) for p in mm.get("table_prefixes") or []]
            for v in mm.get("vendors") or []:
                vendor_row[v] = rid
        for r in sent_rules:
            need, extra = set(), set()
            for t in r["tables"]:
                if t in ev_tables:
                    continue
                rid = table_row.get(t) or next((x for p, x in prefixes if t.startswith(p)), None)
                if t == "CommonSecurityLog":
                    hit = {vendor_row[v] for v in r["vendors"] if v in vendor_row}
                    need |= hit
                    if not hit:
                        extra.add(t)
                elif rid:
                    need.add(rid)
                else:
                    extra.add(t)
            if r["tables"] & ev_tables:
                hit = {rid for rid, mm in smap["rows"].items()
                       if r["event_ids"] & (set(mm.get("event_ids") or []) | (set(mm.get("sysmon_ids") or []) if r["sysmon"] else set()))}
                need |= hit
                if not hit:
                    extra.add("Windows events")
            r["rows"], r["complete"] = need, bool(need) and not extra
        used = set()
        for row in rows:
            hit = [r for r in sent_rules if row["id"] in r["rows"]]
            used |= {r["i"] for r in hit}
            row["sentinel_rules"] = len(hit)
            row["sentinel_alone"] = sum(1 for r in hit if r["complete"] and len(r["rows"]) == 1)
            row["sentinel_high"] = sum(1 for r in hit if r["severity"] == "High")
            rule_index[row["id"]]["m"] = sorted(r["i"] for r in hit)
        left = collections.Counter(t for r in sent_rules if r["i"] not in used for t in r["tables"])
        data["sentinel"] = {"rules": len(sent_rules), "mapped": len(used), "complete": sum(1 for r in sent_rules if r["complete"]),
                            "cve_mentions": sum(1 for r in sent_rules if r["cve_mention"]), "note": smap.get("note", ""),
                            "unmatched_tables": [{"table": t, "rules": n} for t, n in left.most_common(12)]}
        sent_tech_known = {t for r in sent_rules for t in r["techniques"] if t in tech and not tech[t]["retired"]}
        data["totals"]["techniques_all"] = len(all_tech | sig_tech | sent_tech_known)
        data["libraries"].append({"name": "Microsoft Sentinel", "url": "https://github.com/Azure/Azure-Sentinel", "license": "MIT",
                                  "commit": a.sentinel_commit[:7], "commit_date": a.sentinel_date, "rules": len(sent_rules)})
    sent_tech = {t for r in sent_rules for t in r["techniques"]}
    tagged = {t.split(".")[0] for t in (all_tech | sig_tech | sent_tech)}
    parents = {k: v for k, v in tech.items() if "." not in k and not v["retired"]}
    unc = sorted(k for k in parents if k not in tagged)
    data["gaps"] = {"techniques": len(parents), "covered": len(parents) - len(unc), "libraries": len(data["libraries"]),
                    "uncovered": [[k, parents[k]["name"], [tactic_names.get(t, t) for t in TACTIC_ORDER if t in parents[k]["tactics"]]] for k in unc]}
    tw_path = os.path.join(os.path.dirname(a.config), "tripwires.yml")
    if os.path.exists(tw_path):
        tw = load_yaml(tw_path)
        known = {row["id"] for row in rows}
        for it in tw.get("items") or []:
            bad = [i for i in it.get("rows") or [] if i not in known]
            if bad:
                sys.exit(f"tripwires.yml names unknown row ids: {bad}")
        data["tripwires"] = tw
    needs = collections.defaultdict(list)
    for row in rows:
        for i in rule_index[row["id"]]["s"]:
            needs[i].append(row["name"])
    sig_recent = [sr for sr in sigma_rules if sr["date"].replace("/", "-") >= cutoff]
    data["digest"] = {
        "days": a.recent_days, "since": cutoff,
        "splunk_base": f"https://github.com/splunk/security_content/blob/{a.commit or 'develop'}/",
        "sigma_base": f"https://github.com/SigmaHQ/sigma/blob/{a.sigma_commit or 'master'}/",
        "splunk": [[r.get("name", ""), r["_path"], r.get("type", ""), ", ".join(r.get("cve") or []), needs.get(r["_i"], [])] for r in recent_all],
        "sigma": [[sr["title"], sr["path"], sr["level"]] for sr in sorted(sig_recent, key=lambda x: x["date"], reverse=True)],
        "kev": [e["cve"] for e in data["exploited"] if (e.get("added") or "") >= cutoff],
    }
    cmp_path = os.path.join(os.path.dirname(a.config), "compare.yml")
    if os.path.exists(cmp_path):
        cmp = load_yaml(cmp_path)
        known = {row["id"] for row in rows}
        for name, ids in cmp.get("categories") or []:
            bad = [i for i in ids if i not in known]
            if bad:
                sys.exit(f"compare.yml names unknown row ids under {name}: {bad}")
        data["compare"] = cmp
    ret = load_yaml(a.retention) if os.path.exists(a.retention) else {}
    data["retention"] = ret
    os.makedirs(a.out, exist_ok=True)
    splunk_and = {}
    for r in prod:
        entries = [re.split(r"\s+AND\s+", str(e)) for e in (r.get("data_source") or [])]
        if any(len(e) > 1 for e in entries):
            splunk_and[str(r["_i"])] = [[[src["id"] for src in cfg if re.search(src["match"], part.strip())] for part in e] for e in entries]
    data["totals"]["splunk_combined_source_rules"] = len(splunk_and)
    with open(os.path.join(a.out, "rules.json"), "w", encoding="utf-8") as fh:
        json.dump({"build_id": stamp,
                   "splunk_base": f"https://github.com/splunk/security_content/blob/{a.commit or 'develop'}/",
                   "sigma_base": f"https://github.com/SigmaHQ/sigma/blob/{a.sigma_commit or 'master'}/",
                   "splunk": [[r.get("name", ""), r["_path"], r.get("type", ""), ", ".join(r.get("cve") or [])] for r in prod],
                   "sigma": [[sr["title"], sr["path"], sr["level"]] for sr in sigma_rules],
                   "sentinel_base": f"https://github.com/Azure/Azure-Sentinel/blob/{a.sentinel_commit or 'master'}/",
                   "sentinel": [[r["name"], r["path"], r["severity"], "" if r.get("complete") and len(r.get("rows") or ()) == 1 else "also needs another source"] for r in sent_rules],
                   "sentinel_req": {str(r["i"]): sorted(r["rows"]) for r in sent_rules if r.get("complete")},
                   "splunk_and": splunk_and,
                   "rows": rule_index, "packs": pack_index, "stories": story_index,
                   "cves": {c: {"s": sorted(v["s"]), "g": sorted(v["g"])} for c, v in sorted(cve_index.items())}},
                  fh, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(a.out, "data.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(a.out, "checklist.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([f"Build {stamp}", f"Generated {data['generated_utc']}", f"Splunk commit {a.commit[:7]} {a.commit_date}", f"Sigma commit {a.sigma_commit[:7]} {a.sigma_date}",
                    f"KEV {kev_meta.get('version', 'not loaded')}", f"ATT&CK v{attack_version}"])
        w.writerow(["Priority", "Log source", "Environment", "Status", "Splunk rules unlocked", "What to turn on",
                    "How to verify", "Why it matters", "What an investigator gets", "Effort", "Cost", "Starter set",
                    "Sigma rules", "Sigma high or critical", "Alert-grade rules", "Anomaly rules", "Hunting rules",
                    "CVE-linked rules", "Known-exploited CVEs", "ATT&CK techniques", "ATT&CK tactics",
                    "ATT&CK data components", "CIS Controls v8.1", "NIST CSF 2.0", "Log volume",
                    "Default retention and limits", "Checked against vendor documentation", "Checked on", "Not confirmed", "Sentinel rules"])
        for r in rows:
            w.writerow([r["priority"], r["name"], r["environment"], "", r["rules"], r["turn_on"], r["verify"], r["why"],
                        r["investigate"], r["effort"], r["cost"], "Yes" if r["starter"] else "",
                        r["sigma_rules"], r["sigma_high"],
                        r["alert_grade"], r["anomaly"], r["hunting"], r["cve_rules"], "; ".join(r["kev_cves"]), r["techniques_all"],
                        "; ".join(t["name"] for t in r["tactics"]), "; ".join(r["data_components"]),
                        "; ".join(x["id"] for x in r["cis"]), "; ".join(x["id"] for x in r["csf"]), r["volume"],
                        r["retention"], {"checked": "Yes", "partly": "Partly", "not": "No"}[r["verification"]["status"]],
                        r["verification"]["date"], r["verification"]["not_confirmed"], r.get("sentinel_rules", "")])
    for label, items in (("retired ATT&CK IDs", data["totals"]["retired_technique_ids"]),
                         ("unknown ATT&CK IDs", data["totals"]["unknown_technique_ids"]),
                         ("malformed CVE IDs", cve_bad)):
        if items:
            print(f"::warning::{len(items)} {label} upstream: {', '.join(items[:20])}")
    print(f"{stamp}: {len(prod)} production rules, {len(rows)} sources, {len(unmapped)} unmapped source names, ATT&CK v{attack_version}")


if __name__ == "__main__":
    main()
