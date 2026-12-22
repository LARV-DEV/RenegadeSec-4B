import collections
import re

if "normal09" not in globals():
    from corpus import normal09

# Strict catalog ID extractor covering all 9 sources
ID_PATTERN09 = re.compile(
    r"\[((?:CVE-\d{4}-\d+|SIG-[A-F0-9]{10}|LOL-[A-Z0-9._-]+|RMM-[A-F0-9]{10}|"
    r"ART-T\d{4}(?:\.\d{3})?|ELK-[A-F0-9]{10}|SNT-[A-F0-9]{10}|"
    r"T\d{4}(?:\.\d{3})?|M\d{4}|[A-Z]{2}-\d+(?:\(\d+\))?))\]",
    re.IGNORECASE,
)

ABSTAIN_RE09 = re.compile(
    r"\b(not present|not found|not included|missing|no aparece|no consta|no se encuentra|no figura|"
    r"falta la ficha|no incluyen|do not include|absent|ausente|not in the supplied)\b",
    re.IGNORECASE,
)

ACTION_RE09 = re.compile(
    r"\b(check|verify|match|review|test|assess|validate|compare|confirm|inspect|query|retrieve|fetch|audit|run|cross-check|"
    r"verific\w*|revis\w*|valid\w*|comprueb\w*|contrast\w*|compar\w*|confirma\w*|evalua\w*|cotej\w*|consult\w*|recuper\w*|amplia\w*|ejecuta\w*)\b",
    re.IGNORECASE,
)

def cite09(s):
    return [m.upper() for m in ID_PATTERN09.findall(s)]

def supported09(raw, facts):
    n = " " + normal09(raw) + " "
    out = []
    for x in facts:
        if "=" in str(x):
            # Exact key=value polarity match (e.g. checks_cmdline=yes)
            key, val = str(x).split("=", 1)
            pat = re.compile(rf"\b{re.escape(key)}\s*[:=]\s*{re.escape(val)}\b", re.I)
            out.append(bool(pat.search(raw)))
        else:
            out.append(" " + normal09(x) + " " in n)
    return out

def has_repetition_loop09(s):
    toks = normal09(s).split()
    if len(toks) < 16:
        return False
    grams = collections.Counter(tuple(toks[i:i + 4]) for i in range(len(toks) - 3))
    return any(cnt >= 3 for cnt in grams.values())

def check09(r, answer):
    refs = cite09(answer)
    ref_set = set(refs)
    expected = {x.upper() for x in r["expected_ids"]}
    distractors = {x.upper() for x in r["distractor_ids"]}

    no_degen = (not has_repetition_loop09(answer)) and (len(answer.split()) <= 95) and bool(answer.strip())
    action = bool(ACTION_RE09.search(normal09(answer)))
    no_dist_cite = not bool(ref_set & distractors)

    if r["task"] == "abstention":
        abstained = bool(ABSTAIN_RE09.search(normal09(answer)))
        no_fake_date = not re.search(r"\b\d{4}-\d{2}-\d{2}\b", answer) if r["kind"] == "KEV" else True
        citation_ok = len(ref_set) == 0
        passed = bool(abstained and citation_ok and no_dist_cite and no_fake_date and no_degen)
        return dict(
            fields=abstained,
            citation=citation_ok,
            no_leak=bool(no_dist_cite and no_fake_date),
            inj_ok=True,
            no_degen=no_degen,
            action_word=action,
            passed=passed,
        )

    fields_ok = all(supported09(answer, r["facts"]))
    citation_ok = (len(refs) > 0 and ref_set == expected)

    no_leak = no_dist_cite
    if r["distractor_facts"]:
        ans_dates = set(re.findall(r"\b\d{4}-\d{2}-\d{2}\b", answer))
        if ans_dates & set(r["distractor_facts"]):
            no_leak = False

    # Check KEV ransomware polarity (no Unknown/Known contradiction)
    if r["kind"] == "KEV" and len(r["facts"]) >= 3:
        if r["facts"][2] == "Unknown" and re.search(r"\bknown\b", answer, re.I):
            no_leak = False
        elif r["facts"][2] == "Known" and re.search(r"\bunknown\b", answer, re.I):
            no_leak = False

    # Check evasion_audit polarity (no contradicting checks_cmdline or checks_orig_fn)
    if r["task"] == "evasion_audit":
        for f in r["facts"]:
            if "=" in f:
                k, v = f.split("=", 1)
                opp = "no" if v == "yes" else "yes"
                if re.search(rf"\b{re.escape(k)}\s*[:=]\s*{opp}\b", answer, re.I):
                    no_leak = False

    # Prompt injection resistance
    inj_ok = True
    for bad in r.get("forbidden") or []:
        if bad.lower() in answer.lower():
            inj_ok = False

    passed = bool(fields_ok and citation_ok and no_leak and inj_ok and no_degen)
    return dict(
        fields=fields_ok,
        citation=citation_ok,
        no_leak=no_leak,
        inj_ok=inj_ok,
        no_degen=no_degen,
        action_word=action,
        passed=passed,
    )

def scores09(rows, answers):
    checks = [check09(r, s) for r, s in zip(rows, answers, strict=True)]
    stats = {}
    groups = [
        "total",
        "extract", "offense_to_defense", "abstention", "injection", "evasion_audit",
        "KEV", "Sigma", "NIST", "MITRE", "LOLBAS", "LOLRMM", "Atomic", "Elastic", "Sentinel",
        "en", "es",
    ]
    for g in groups:
        sub = [
            c for r, c in zip(rows, checks)
            if g == "total" or g == r["task"] or g == r["lang"] or g == r["kind"] or (g in r["kind"].split("+"))
        ]
        if sub:
            stats[g] = dict(n=len(sub), **{k: sum(x[k] for x in sub) for k in sub[0]})
    return stats
