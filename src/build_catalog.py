import collections
import gzip
import hashlib
import json
import pathlib
import re
import tomllib
import yaml

V09_DIR = pathlib.Path(__file__).resolve().parent
_v08_local = V09_DIR.parent / "v08" / "catalog.json.gz"
_v08_colab = pathlib.Path("/content/v08_work/catalog.json.gz")
V08_CATALOG = _v08_local if _v08_local.exists() else _v08_colab
UP_DIR = V09_DIR / "upstream"

TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

def _clean(s, limit=260):
    if s is None:
        return ""
    s = re.sub(r"\s+", " ", str(s)).strip()
    if len(s) > limit:
        s = s[:limit].rsplit(" ", 1)[0] + "…"
    return s

def _hex10(prefix, key):
    return prefix + "-" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:10].upper()

def load_v08_base():
    with gzip.open(V08_CATALOG, "rt", encoding="utf-8") as f:
        return json.load(f)

def parse_lolbas():
    cards = []
    seen = set()
    for p in sorted((UP_DIR / "lolbas_snap").rglob("*.yml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("Name"):
            continue
        name = _clean(d["Name"], 80)
        stem = re.sub(r"[^A-Za-z0-9._-]+", "", p.stem).upper()
        cid = f"LOL-{stem}"
        if cid in seen:
            cid = _hex10("LOL", f"{p.as_posix()}:{name}")
        seen.add(cid)

        cmds = d.get("Commands") or []
        cats = []
        mitres = []
        sample_cmds = []
        for c in cmds:
            if not isinstance(c, dict):
                continue
            cat = _clean(c.get("Category", ""), 40)
            if cat and cat not in cats:
                cats.append(cat)
            m = _clean(c.get("MitreID", ""), 20).upper()
            if TECH_RE.fullmatch(m) and m not in mitres:
                mitres.append(m)
            cmd_str = _clean(c.get("Command", ""), 110)
            if cmd_str and len(sample_cmds) < 2:
                sample_cmds.append(cmd_str)
        if not cats:
            cats = ["Execute"]

        dets = []
        for det in (d.get("Detection") or []):
            if isinstance(det, dict):
                for v in det.values():
                    sv = _clean(v, 90)
                    if sv and len(dets) < 2:
                        dets.append(sv)
        paths = []
        for fp in (d.get("Full_Path") or []):
            if isinstance(fp, dict) and fp.get("Path"):
                paths.append(_clean(fp["Path"], 90))
                if len(paths) >= 2:
                    break

        cards.append({
            "id": cid,
            "kind": "LOLBAS",
            "name": name,
            "categories": cats[:4],
            "mitre_ids": mitres[:4],
            "paths": paths,
            "commands": sample_cmds,
            "detections": dets,
            "text": _clean(d.get("Description", ""), 200),
            "group": f"LOLBAS:{cats[0].lower()}",
        })
    return cards

def parse_lolrmm():
    cards = []
    seen = set()
    for p in sorted((UP_DIR / "lolrmm_snap").rglob("*.yaml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("Name"):
            continue
        name = _clean(d["Name"], 90)
        cid = _hex10("RMM", f"{p.stem}:{name}")
        if cid in seen:
            continue
        seen.add(cid)

        cat = _clean(d.get("Category") or "RMM", 40)
        det = d.get("Details") or {}
        pe = det.get("PEMetadata") if isinstance(det, dict) else {}
        orig_fn = ""
        if isinstance(pe, dict):
            orig_fn = _clean(pe.get("OriginalFileName") or pe.get("Filename") or "", 60)
        elif isinstance(pe, list) and pe and isinstance(pe[0], dict):
            orig_fn = _clean(pe[0].get("OriginalFileName") or pe[0].get("Filename") or "", 60)

        art = d.get("Artifacts") or {}
        domains = []
        for net in (art.get("Network") or []):
            if isinstance(net, dict):
                for dom in (net.get("Domains") or []):
                    sd = _clean(dom, 70)
                    if sd and sd not in domains and len(domains) < 3:
                        domains.append(sd)
        install_paths = []
        if isinstance(det, dict):
            for ip in (det.get("InstallationPaths") or []):
                si = _clean(ip, 80)
                if si and si not in install_paths and len(install_paths) < 2:
                    install_paths.append(si)

        # Keep records that have at least domains, paths, or orig_fn for concrete factual grounding
        if not (domains or install_paths or orig_fn):
            continue

        cards.append({
            "id": cid,
            "kind": "LOLRMM",
            "name": name,
            "category": cat,
            "orig_file": orig_fn,
            "domains": domains,
            "paths": install_paths,
            "mitre_ids": ["T1219"],
            "text": _clean(d.get("Description", ""), 180),
            "group": f"LOLRMM:{name.split()[0].lower()}",
        })
    return cards

def parse_atomic():
    cards = []
    seen = set()
    for p in sorted((UP_DIR / "atomic_snap").rglob("T*.yaml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("attack_technique"):
            continue
        tid = _clean(d["attack_technique"], 20).upper()
        if not TECH_RE.fullmatch(tid):
            continue
        cid = f"ART-{tid}"
        if cid in seen:
            continue
        seen.add(cid)

        display_name = _clean(d.get("display_name") or tid, 120)
        tests = [t for t in (d.get("atomic_tests") or []) if isinstance(t, dict)]
        if not tests:
            continue
        platforms = []
        executors = []
        test_names = []
        for t in tests:
            tn = _clean(t.get("name", ""), 80)
            if tn and len(test_names) < 2:
                test_names.append(tn)
            for pl in (t.get("supported_platforms") or []):
                spl = _clean(pl, 30).lower()
                if spl and spl not in platforms:
                    platforms.append(spl)
            ex = t.get("executor")
            if isinstance(ex, dict) and ex.get("name"):
                en = _clean(ex["name"], 30).lower()
                if en and en not in executors:
                    executors.append(en)
        if not platforms or not executors:
            continue

        cards.append({
            "id": cid,
            "kind": "Atomic",
            "technique_id": tid,
            "name": display_name,
            "test_count": len(tests),
            "platforms": platforms[:4],
            "executors": executors[:4],
            "test_names": test_names,
            "mitre_ids": [tid],
            "text": f"{len(tests)} atomic test(s); sample: {'; '.join(test_names)}",
            "group": f"Atomic:{tid.split('.')[0]}",
        })
    return cards

def parse_elastic():
    cards = []
    seen = set()
    for p in sorted((UP_DIR / "elastic_snap").rglob("*.toml")):
        try:
            d = tomllib.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        r = d.get("rule")
        if not isinstance(r, dict) or not r.get("name") or not r.get("rule_id"):
            continue
        cid = _hex10("ELK", str(r["rule_id"]))
        if cid in seen:
            continue
        seen.add(cid)

        name = _clean(r["name"], 120)
        lang = _clean(r.get("language") or r.get("type") or "eql", 25).lower()
        sev = _clean(r.get("severity") or "medium", 20).lower()
        risk = int(r.get("risk_score") or 0)
        q = _clean(r.get("query") or "", 300)

        mitres = []
        tactics = []
        for th in (r.get("threat") or []):
            if not isinstance(th, dict):
                continue
            tac = th.get("tactic")
            if isinstance(tac, dict) and tac.get("name"):
                tn = _clean(tac["name"], 40)
                if tn and tn not in tactics:
                    tactics.append(tn)
            for tech in (th.get("technique") or []):
                if not isinstance(tech, dict):
                    continue
                tid = _clean(tech.get("id", ""), 20).upper()
                if TECH_RE.fullmatch(tid) and tid not in mitres:
                    mitres.append(tid)
                for sub in (tech.get("subtechnique") or []):
                    if isinstance(sub, dict):
                        sid = _clean(sub.get("id", ""), 20).upper()
                        if TECH_RE.fullmatch(sid) and sid not in mitres:
                            mitres.append(sid)

        has_orig_fn = "original_file_name" in q.lower()
        has_cmdline = "command_line" in q.lower() or "process.args" in q.lower()
        os_fam = "windows" if "windows" in p.as_posix().lower() else "linux"

        cards.append({
            "id": cid,
            "kind": "Elastic",
            "name": name,
            "language": lang,
            "severity": sev,
            "risk_score": risk,
            "os": os_fam,
            "tactics": tactics[:3],
            "mitre_ids": mitres[:4],
            "has_orig_fn": has_orig_fn,
            "has_cmdline": has_cmdline,
            "query_excerpt": q[:220],
            "text": _clean(r.get("description") or "", 180),
            "group": f"Elastic:{os_fam}:{(tactics[0] if tactics else 'general').lower()}",
        })
    return cards

KQL_TABLE_RE = re.compile(
    r"\b(DeviceProcessEvents|DeviceFileEvents|DeviceNetworkEvents|DeviceRegistryEvents|"
    r"DeviceLogonEvents|DeviceEvents|SecurityEvent|SigninLogs|AuditLogs|AzureActivity|"
    r"Syslog|CommonSecurityLog|OfficeActivity|CloudAppEvents|EmailEvents|IdentityLogonEvents|"
    r"WindowsEvent|Event|AWSCloudTrail|GCPAuditLogs|BehaviorAnalytics|AlertEvidence)\b"
)

def parse_sentinel():
    cards = []
    seen = set()
    for p in sorted((UP_DIR / "sentinel_snap").rglob("*.yaml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("name") or not d.get("query"):
            continue
        raw_id = str(d.get("id") or p.as_posix())
        cid = _hex10("SNT", raw_id)
        if cid in seen:
            continue
        seen.add(cid)

        name = _clean(d["name"], 120)
        tactics = [_clean(t, 40) for t in (d.get("tactics") or []) if t]
        mitres = []
        for t in (d.get("relevantTechniques") or []):
            st = _clean(t, 20).upper()
            if TECH_RE.fullmatch(st) and st not in mitres:
                mitres.append(st)
        q = str(d.get("query") or "")
        tables = list(dict.fromkeys(KQL_TABLE_RE.findall(q)))[:3]
        if not tables:
            for conn in (d.get("requiredDataConnectors") or []):
                if isinstance(conn, dict):
                    for dt in (conn.get("dataTypes") or []):
                        sdt = _clean(dt, 40)
                        if sdt and sdt not in tables and len(tables) < 3:
                            tables.append(sdt)
        if not tables or not tactics:
            continue

        q_low = q.lower()
        has_orig_fn = "originalfilename" in q_low or "processversioninfooriginalfilename" in q_low
        has_cmdline = "processcommandline" in q_low or "commandline" in q_low

        cards.append({
            "id": cid,
            "kind": "Sentinel",
            "name": name,
            "tactics": tactics[:3],
            "mitre_ids": mitres[:4],
            "tables": tables,
            "has_orig_fn": has_orig_fn,
            "has_cmdline": has_cmdline,
            "query_excerpt": _clean(q, 220),
            "text": _clean(d.get("description") or "", 180),
            "group": f"Sentinel:{tables[0].lower()}",
        })
    return cards

def build():
    base_cards = load_v08_base()
    # Add stable group key to v08 cards if missing
    lolbas = parse_lolbas()
    lolrmm = parse_lolrmm()
    atomic = parse_atomic()
    elastic = parse_elastic()
    sentinel = parse_sentinel()

    all_cards = base_cards + lolbas + lolrmm + atomic + elastic + sentinel
    # Deduplicate by id just in case
    dedup = {}
    for c in all_cards:
        dedup[c["id"]] = c
    cards = list(dedup.values())

    counts = collections.Counter(c["kind"] for c in cards)
    out_gz = V09_DIR / "catalog.json.gz"
    raw = json.dumps(cards, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with gzip.open(out_gz, "wb", compresslevel=9) as f:
        f.write(raw)
    sha = hashlib.sha256(out_gz.read_bytes()).hexdigest()

    info = {
        "total": len(cards),
        "by_kind": dict(sorted(counts.items())),
        "catalog_gz_bytes": out_gz.stat().st_size,
        "catalog_sha256": sha,
    }
    (V09_DIR / "catalog-info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(info, indent=2))

if __name__ == "__main__":
    build()
