#!/usr/bin/env python3
"""
Deterministic Security Verifiers & Offline Tools for RenegadeSec-4B v1.0
- MITRE ATT&CK Enterprise STIX ID <-> Official Name verifier & mismatch detector/corrector
- MITRE CWE Top-35 ID verifier
- Strict Sigma YAML validator (catches duplicate YAML keys that yaml.safe_load silently drops)
- Safe offline PowerShell -EncodedCommand (UTF-16LE / UTF-8) decoder
- Pre-retrieval ATT&CK indicator matcher for high-risk sub-technique families (e.g. T1003.001..008)
"""

from __future__ import annotations

import base64
import fnmatch
import json
import pathlib
import re
import urllib.request
import yaml

ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)

# Built-in offline fallback for core ATT&CK sub-techniques (enriched live from STIX when network/cache available)
BUILTIN_ATTACK: dict[str, tuple[str, str]] = {
    "T1003": ("OS Credential Dumping", "credential-access"),
    "T1003.001": ("LSASS Memory", "credential-access"),
    "T1003.002": ("Security Account Manager", "credential-access"),
    "T1003.003": ("NTDS", "credential-access"),
    "T1003.004": ("LSA Secrets", "credential-access"),
    "T1003.005": ("Cached Domain Credentials", "credential-access"),
    "T1003.006": ("DCSync", "credential-access"),
    "T1003.007": ("Proc Filesystem", "credential-access"),
    "T1003.008": ("/etc/passwd and /etc/shadow", "credential-access"),
    "T1021.002": ("SMB/Windows Admin Shares", "lateral-movement"),
    "T1021.006": ("Windows Remote Management", "lateral-movement"),
    "T1027": ("Obfuscated Files or Information", "defense-evasion"),
    "T1053.005": ("Scheduled Task", "execution, persistence, privilege-escalation"),
    "T1059.001": ("PowerShell", "execution"),
    "T1059.002": ("AppleScript", "execution"),
    "T1059.003": ("Windows Command Shell", "execution"),
    "T1059.004": ("Unix Shell", "execution"),
    "T1059.005": ("Visual Basic", "execution"),
    "T1059.006": ("Python", "execution"),
    "T1059.007": ("JavaScript", "execution"),
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1140": ("Deobfuscate/Decode Files or Information", "defense-evasion"),
    "T1190": ("Exploit Public-Facing Application", "initial-access"),
    "T1202": ("Indirect Command Execution", "defense-evasion"),
    "T1218.005": ("Mshta", "defense-evasion"),
    "T1218.010": ("Regsvr32", "defense-evasion"),
    "T1218.011": ("Rundll32", "defense-evasion"),
    "T1505.003": ("Web Shell", "persistence"),
    "T1543.003": ("Windows Service", "persistence, privilege-escalation"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "persistence, privilege-escalation"),
    "T1550.002": ("Pass the Hash", "defense-evasion, lateral-movement"),
    "T1558.001": ("Golden Ticket", "credential-access"),
    "T1558.003": ("Kerberoasting", "credential-access"),
    "T1558.004": ("AS-REP Roasting", "credential-access"),
    "T1566": ("Phishing", "initial-access"),
}

# Semantic keyword -> canonical sub-technique ID (prevents sibling confusions like T1003.002/005 vs T1003.001!)
INDICATOR_TO_ATTACK: list[tuple[re.Pattern[str], list[str]]] = [
    (re.compile(r"\b(lsass|minidump|comsvcs\.dll|procdump|sekurlsa)\b", re.I), ["T1003.001"]),
    (re.compile(r"\b(rundll32(?:\.exe)?)\b", re.I), ["T1218.011"]),
    (re.compile(r"\b(hkLM\\sam|reg\s+save\s+.*sam|security\s+account\s+manager)\b", re.I), ["T1003.002"]),
    (re.compile(r"\b(ntds\.dit|ntdsutil)\b", re.I), ["T1003.003"]),
    (re.compile(r"\b(lsa\s+secrets)\b", re.I), ["T1003.004"]),
    (re.compile(r"\b(dcc2|mscash|cached\s+domain\s+credentials)\b", re.I), ["T1003.005"]),
    (re.compile(r"\b(dcsync|lsadump::dcsync|ms-drsr)\b", re.I), ["T1003.006"]),
    (re.compile(r"\b(kerberoast|4769.*0x17|spn.*tgs)\b", re.I), ["T1558.003"]),
    (re.compile(r"\b(as-?rep\s*roast)\b", re.I), ["T1558.004"]),
    (re.compile(r"\b(golden\s+ticket|krbtgt)\b", re.I), ["T1558.001"]),
    (re.compile(r"\b(pass[\s-]+the[\s-]+hash|pth)\b", re.I), ["T1550.002"]),
    (re.compile(r"\b(mshta(?:\.exe)?)\b", re.I), ["T1218.005"]),
    (re.compile(r"\b(regsvr32(?:\.exe)?)\b", re.I), ["T1218.010"]),
    (re.compile(r"\b(schtasks|scheduled\s+task)\b", re.I), ["T1053.005"]),
    (re.compile(r"\b(webshell|web\s+shell)\b", re.I), ["T1505.003"]),
]

BUILTIN_CWE: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    "CWE-94": "Improper Control of Generation of Code ('Code Injection')",
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "CWE-125": "Out-of-bounds Read",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-269": "Improper Privilege Management",
    "CWE-287": "Improper Authentication",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-362": "Race Condition",
    "CWE-416": "Use After Free",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-611": "Improper Restriction of XML External Entity Reference ('XXE')",
    "CWE-639": "Authorization Bypass Through User-Controlled Key ('IDOR / BOLA')",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1321": "Prototype Pollution",
    "CWE-1336": "Improper Neutralization of Special Elements Used in a Template Engine ('SSTI')",
}

# PowerShell accepts any unambiguous prefix of -EncodedCommand, the -ec alias, and "/" instead of "-"
_ENC_FLAGS = "|".join(["encodedcommand"[:i] for i in range(14, 0, -1)] + ["ec"])
PS_ENC_RE = re.compile(rf"(?<![\w/-])[-/](?:{_ENC_FLAGS})\s+['\"]?([A-Za-z0-9+/=]{{12,}})['\"]?", re.I)
TID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.I)
YAML_BLOCK_RE = re.compile(r"```(?:yaml|yml)\s*(.*?)```", re.S | re.I)


class StrictNoDupLoader(yaml.SafeLoader):
    """YAML SafeLoader that raises ValueError on duplicate mapping keys."""


def _construct_mapping_no_dup(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"Duplicate YAML key detected: '{key}' (use '|contains|all' list instead)")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


StrictNoDupLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_dup,
)


def load_attack_stix_map(cache_path: pathlib.Path | None = None, fetch_online: bool = True) -> dict[str, tuple[str, str]]:
    """Load official MITRE ATT&CK Enterprise ID -> (name, tactics) map with offline fallback."""
    out = dict(BUILTIN_ATTACK)
    raw_data = None
    if cache_path and cache_path.exists():
        try:
            raw_data = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            raw_data = None
    if raw_data is None and fetch_online:
        try:
            req = urllib.request.Request(ATTACK_STIX_URL, headers={"User-Agent": "RenegadeSec-4B-Verifier/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw_bytes = resp.read()
            raw_data = json.loads(raw_bytes.decode("utf-8"))
            if cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_bytes(raw_bytes)
        except Exception:
            raw_data = None
    if isinstance(raw_data, dict):
        for obj in raw_data.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ext = [
                r.get("external_id")
                for r in obj.get("external_references", [])
                if r.get("source_name") == "mitre-attack" and r.get("external_id")
            ]
            if not ext:
                continue
            tid = ext[0].upper()
            tactics = ", ".join(
                p.get("phase_name", "")
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            )
            out[tid] = (str(obj.get("name", "")).strip(), tactics)
    return out


def suggest_attack_candidates(query: str, attack_map: dict[str, tuple[str, str]]) -> list[str]:
    """Deterministically retrieve verified ATT&CK STIX reference lines for known high-signal indicators."""
    ids: list[str] = []
    for pat, tids in INDICATOR_TO_ATTACK:
        if pat.search(query):
            for tid in tids:
                if tid not in ids and tid in attack_map:
                    ids.append(tid)
    return [f"- [{tid}] {attack_map[tid][0]} | tactics={attack_map[tid][1]}" for tid in ids]


def safe_decode_ps_enc(text: str) -> list[tuple[str, str, str]]:
    """Safely decode PowerShell -EncodedCommand Base64 (UTF-16LE / UTF-8) offline without execution."""
    hits: list[tuple[str, str, str]] = []
    for m in PS_ENC_RE.finditer(text):
        b64 = m.group(1)
        pad = "=" * ((4 - len(b64) % 4) % 4)
        try:
            raw = base64.b64decode(b64 + pad, validate=False)
            dec = None
            if len(raw) >= 2 and len(raw) % 2 == 0:
                try:
                    cand = raw.decode("utf-16le")
                    if sum(c.isprintable() or c in "\r\n\t" for c in cand) / max(1, len(cand)) > 0.85:
                        dec = ("UTF-16LE", cand)
                except Exception:
                    pass
            if dec is None:
                cand = raw.decode("utf-8", errors="ignore")
                if cand and sum(c.isprintable() or c in "\r\n\t" for c in cand) / max(1, len(cand)) > 0.85:
                    dec = ("UTF-8", cand)
            if dec:
                hits.append((b64[:24], dec[0], dec[1]))
        except Exception:
            pass
    return hits


def _has_sigma_condition(detection: dict) -> bool:
    condition = detection.get("condition")
    conditions = condition if isinstance(condition, list) else [condition]
    return bool(conditions) and all(isinstance(c, str) and c.strip() for c in conditions)


def _undefined_sigma_selections(detection: dict) -> list[str]:
    """Selection names used in `condition` that `detection` never defines (wildcards allowed)."""
    conditions = detection["condition"]
    names = [k for k in detection if k not in ("condition", "timeframe")]
    missing: list[str] = []
    for cond in conditions if isinstance(conditions, list) else [conditions]:
        for token in re.findall(r"[\w*.-]+", str(cond).split("|")[0]):
            if token.lower() in {"and", "or", "not", "of", "all", "them"} or token.isdigit():
                continue
            if not any(fnmatch.fnmatchcase(str(n), token) for n in names):
                missing.append(token)
    return missing


def validate_sigma_yaml_blocks(text: str) -> list[tuple[bool, str]]:
    """Validate every fenced YAML block in an assistant reply using StrictNoDupLoader."""
    results: list[tuple[bool, str]] = []
    for m in YAML_BLOCK_RE.finditer(text):
        block = m.group(1).strip()
        try:
            parsed = yaml.load(block, Loader=StrictNoDupLoader)
            if not (isinstance(parsed, dict) and "detection" in parsed and "logsource" in parsed):
                results.append((False, "YAML parsed but missing required Sigma keys ('logsource'/'detection')"))
            elif not (isinstance(parsed["detection"], dict) and _has_sigma_condition(parsed["detection"])):
                results.append((False, "Sigma 'detection' has no 'condition'"))
            elif missing := _undefined_sigma_selections(parsed["detection"]):
                results.append((False, f"Sigma condition uses undefined selection(s): {', '.join(missing)}"))
            else:
                results.append((True, "STRICT_YAML_OK"))
        except Exception as e:
            results.append((False, str(e)))
    return results


def verify_and_annotate_attack_ids(
    answer: str,
    query: str,
    attack_map: dict[str, tuple[str, str]],
) -> tuple[str, list[str]]:
    """
    Deterministically audit every MITRE ATT&CK ID emitted by the LLM against official STIX.
    Catches sibling sub-technique mismatches (e.g., model writes 'T1003.002 — LSASS Memory'
    when STIX defines T1003.002 = 'Security Account Manager' and LSASS Memory = 'T1003.001').
    """
    warnings: list[str] = []
    cited_ids = sorted({m.upper() for m in TID_RE.findall(answer)})
    if not cited_ids:
        return answer, warnings

    # Build expected sibling hints from both query and answer text
    expected_from_text: set[str] = set()
    for pat, tids in INDICATOR_TO_ATTACK:
        if pat.search(query) or pat.search(answer):
            expected_from_text.update(tids)

    corrections: list[str] = []
    # The built-in fallback is a small subset: without the full STIX map, "not listed" does not mean "does not exist"
    has_full_map = len(attack_map) > len(BUILTIN_ATTACK)
    for tid in cited_ids:
        if tid not in attack_map:
            if not has_full_map:
                warnings.append(f"Unverified ATT&CK ID {tid} (offline fallback list)")
                continue
            warnings.append(f"Unknown ATT&CK ID {tid}")
            corrections.append(f"- `{tid}` no existe en MITRE ATT&CK Enterprise STIX.")
            continue
        official_name, official_tac = attack_map[tid]
        # Check if an adjacent sub-technique under the SAME parent (e.g. T1003.*) is strongly indicated
        parent = tid.split(".")[0]
        siblings = [e for e in expected_from_text if e.startswith(parent + ".") and e != tid]
        name_matches = official_name.lower() in answer.lower()
        parent_name = re.escape(attack_map.get(parent, ("", ""))[0])
        for exp_id in sorted(siblings):
            # "T1003.005 - LSASS Memory" is wrong even if the right ID is cited elsewhere
            exp_label = re.escape(attack_map[exp_id][0])
            sep = r"[^\w\n,;.)]*"  # stop at a new item: in "SAM (T1003.002), LSASS Memory (T1003.001)" both are right
            mislabeled = re.search(rf"\b{re.escape(tid)}\b{sep}(?:{parent_name}{sep})?{exp_label}(?!\w)", answer, re.I)
            # Without that label, trust an ID that the text supports or that is cited next to the expected one
            unsupported = not name_matches and tid not in expected_from_text and exp_id not in cited_ids
            if mislabeled or unsupported:
                exp_name, exp_tac = attack_map[exp_id]
                warnings.append(f"Mismatch: {tid} ({official_name}) -> corrected to {exp_id} ({exp_name})")
                corrections.append(
                    f"- **Corrección STIX verificada:** `{tid}` corresponde oficialmente a *{official_name}* (`{official_tac}`); "
                    f"para *{exp_name}* el ID oficial correcto es **`{exp_id}`** (`{exp_tac}`)."
                )

    if corrections:
        annotated = answer + "\n\n---\n**Verificador determinista MITRE ATT&CK STIX:**\n" + "\n".join(corrections)
        return annotated, warnings
    return answer, warnings
