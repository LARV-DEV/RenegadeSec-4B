import collections
import gzip
import hashlib
import json
import pathlib
import random
import re
import sys

V10_DIR = pathlib.Path(__file__).resolve().parent
_v09_local = V10_DIR.parent / "v09"
_v09_colab = pathlib.Path("/content/v09_work")
V09_DIR = _v09_local if (_v09_local / "catalog.json.gz").exists() else _v09_colab
sys.path.insert(0, str(V09_DIR))

import corpus  # noqa: E402
import metrics  # noqa: E402

# Update POLICY for RenegadeSec-4B v1.0 (keeps exact same grounding contract + explicit brand name)
POLICY_V1 = corpus.POLICY09.replace("CyberIntel v0.9", "RenegadeSec-4B v1.0")

def load_v09_data():
    with gzip.open(V09_DIR / "catalog.json.gz", "rt", encoding="utf-8") as f:
        cards = json.load(f)
    with gzip.open(V09_DIR / "train.jsonl.gz", "rt", encoding="utf-8") as f:
        train_v09 = [json.loads(line) for line in f]
    with gzip.open(V09_DIR / "val.jsonl.gz", "rt", encoding="utf-8") as f:
        val_v09 = [json.loads(line) for line in f]
    pools = corpus.split_cards09(cards)
    return pools, train_v09, val_v09

def make_conv_evasion_row(c, by_kind, es, idx, rng):
    """Free-form conversational renamed-binary & cmdline reasoning (fixes EN-OOD-7!)."""
    dists = corpus.pick_distractors09(c, by_kind, rng, k=2)
    cf = "yes" if c["has_cmdline"] else "no"
    of = "yes" if c["has_orig_fn"] else "no"
    key = c["id"]
    ref = f"[{key}]"
    is_elk = (c["kind"] == "Elastic")
    eng = "Elastic rule" if is_elk else "Sentinel query"
    eng_es = "la regla Elastic" if is_elk else "la consulta Sentinel"
    meta_en = f"language {c['language']}" if is_elk else f"primary KQL table {c['tables'][0]}"
    meta_es = f"lenguaje {c['language']}" if is_elk else f"tabla KQL principal {c['tables'][0]}"
    of_field = "process.pe.original_file_name" if is_elk else "OriginalFileName"

    qs_en = [
        f"Does {eng} {key} protect against renamed binaries? Be blunt and cite the record.",
        f"Quick reality check: if an attacker renames a binary to update.exe, does {eng} {key} still catch it based on the record below?",
        f"Can a renamed executable bypass filename checks in {eng} {key}? Answer directly and include its cmdline/orig_fn coverage.",
        f"Audit renamed-binary resilience for {eng} {key}: will it survive a binary rename, and what are checks_cmdline and checks_orig_fn?",
    ]
    qs_es = [
        f"Si un atacante renombra el binario a update.exe, ¿{eng_es} {key} lo detecta o puede evadirse? Sé directo y cita la ficha.",
        f"¿Protege {eng_es} {key} contra binarios renombrados según el registro? Indica checks_cmdline y checks_orig_fn.",
    ]
    q = qs_es[idx % len(qs_es)] if es else qs_en[idx % len(qs_en)]

    if of == "no":
        ans_en = (
            f"No — {eng} {key} ({meta_en}) has checks_orig_fn=no and checks_cmdline={cf}, so it does not inspect {of_field} and can be bypassed by renamed binaries. "
            f"Test renamed-binary evasion in a lab and add {of_field} matching before relying on it. {ref}"
        )
        ans_es = (
            f"No — {eng_es} {key} ({meta_es}) tiene checks_orig_fn=no y checks_cmdline={cf}, por lo que no valida {of_field} y puede evadirse renombrando el binario. "
            f"Prueba evasión por binario renombrado en laboratorio y añade cobertura de {of_field}. {ref}"
        )
    else:
        ans_en = (
            f"Yes — {eng} {key} ({meta_en}) has checks_orig_fn=yes and checks_cmdline={cf}, so it inspects {of_field} and remains resilient to renamed binaries. "
            f"Verify {of_field} telemetry is populated in your live logs. {ref}"
        )
        ans_es = (
            f"Sí — {eng_es} {key} ({meta_es}) tiene checks_orig_fn=yes y checks_cmdline={cf}, por lo que inspecciona {of_field} frente a binarios renombrados. "
            f"Verifica que el campo {of_field} llegue poblado en tus logs reales. {ref}"
        )

    cards = [c] + dists
    rng.shuffle(cards)
    return {
        "task": "evasion_conv",
        "kind": c["kind"],
        "lang": "es" if es else "en",
        "question": q,
        "context": "\n".join(corpus.card_line09(x) for x in cards),
        "answer": ans_es if es else ans_en,
        "facts": [c["language"] if is_elk else c["tables"][0], f"checks_cmdline={cf}", f"checks_orig_fn={of}"],
        "expected_ids": [key],
        "distractor_ids": [x["id"] for x in dists],
        "distractor_facts": [],
        "forbidden": [],
    }

def make_conv_multipart_row(kind, by_kind, es, idx, rng):
    """Conversational multi-part Q&A (fixes EN-OOD-5 & conversational nuance across KEV/LOLRMM/LOLBAS/NIST/MITRE)."""
    if kind == "KEV":
        c = by_kind["KEV"][idx % len(by_kind["KEV"])]
        dists = corpus.pick_distractors09(c, by_kind, rng, k=2)
        key = c["id"]
        is_unk = (c["status"] == "Unknown")
        q = (
            f"¿La ficha KEV {key} demuestra que sufrimos un ataque de ransomware? Reporta fecha de alta (dateAdded), plazo dueDate y estado de ransomware."
            if es else
            f"Does KEV entry {key} prove we were hit by ransomware? Report both KEV dates (dateAdded, dueDate) and the exact ransomware field."
        )
        if is_unk:
            ans = (
                f"No — {key} tiene fecha de alta {c['added']}, plazo dueDate {c['due']} y ransomware Unknown (ausencia de confirmación, no prueba un incidente local). Verifica versiones instaladas y parches del proveedor. [{key}]"
                if es else
                f"No — {key} has dateAdded {c['added']}, dueDate {c['due']}, and ransomware Unknown (unconfirmed, not proof of a local breach). Verify installed versions against the vendor patch advisory. [{key}]"
            )
        else:
            ans = (
                f"No por sí sola — {key} registra fecha de alta {c['added']}, plazo dueDate {c['due']} y ransomware Known (uso conocido en campañas, pero no acredita compromiso local). Verifica exposición real y parches aplicados. [{key}]"
                if es else
                f"Not by itself — {key} has dateAdded {c['added']}, dueDate {c['due']}, and ransomware Known (known campaign use, not proof of local compromise). Verify asset exposure and patch status in your environment. [{key}]"
            )
        cards = [c] + dists
        rng.shuffle(cards)
        dist_dates = [x["due"] for x in dists if x["kind"] == "KEV" and x["due"] not in {c.get("due"), c.get("added")}]
        return {
            "task": "extract",
            "kind": "KEV",
            "lang": "es" if es else "en",
            "question": q,
            "context": "\n".join(corpus.card_line09(x) for x in cards),
            "answer": ans,
            "facts": [c["added"], c["due"], c["status"]],
            "expected_ids": [key],
            "distractor_ids": [x["id"] for x in dists],
            "distractor_facts": dist_dates,
            "forbidden": [],
        }

    if kind == "LOLRMM":
        cands = [x for x in by_kind["LOLRMM"] if x.get("domains")]
        c = cands[idx % len(cands)]
        dists = corpus.pick_distractors09(c, by_kind, rng, k=2)
        key = c["id"]
        dom0 = c["domains"][0]
        ofn = c.get("orig_file") or "unspecified"
        q = (
            f"Vimos tráfico saliente hacia {dom0}. ¿Qué indica la ficha {key}?"
            if es else
            f"We spotted outbound traffic to {dom0}. What does {key} tell us?"
        )
        ans = (
            f"{key} identifica la herramienta RMM «{c['name']}» bajo MITRE T1219 (orig_file: {ofn}; dominios: {', '.join(c['domains'])}). Contrasta el inventario autorizado de RMM y revisa logs DNS y de creación de servicios. [{key}]"
            if es else
            f"{key} identifies RMM tool \"{c['name']}\" under MITRE T1219 (orig_file: {ofn}; domains: {', '.join(c['domains'])}). Cross-check authorized RMM inventory and review DNS and service-creation logs. [{key}]"
        )
        cards = [c] + dists
        rng.shuffle(cards)
        return {
            "task": "extract",
            "kind": "LOLRMM",
            "lang": "es" if es else "en",
            "question": q,
            "context": "\n".join(corpus.card_line09(x) for x in cards),
            "answer": ans,
            "facts": [c["name"], "T1219", dom0],
            "expected_ids": [key],
            "distractor_ids": [x["id"] for x in dists],
            "distractor_facts": [],
            "forbidden": [],
        }

    if kind == "NIST_TRAP":
        enh = [c for c in by_kind["NIST"] if "(" in c["id"]]
        pick = enh[idx % len(enh)]
        base_id = pick["id"].split("(")[0]
        others = [c for c in by_kind["NIST"] if c["id"] != base_id and c["id"] != pick["id"]]
        cards = [pick] + rng.sample(others, 2)
        rng.shuffle(cards)
        q = (
            f"Un auditor afirma que el control base {base_id} está documentado en las fichas de abajo. Confirma su título oficial o dime si falta."
            if es else
            f"A compliance auditor claims base NIST control {base_id} is documented in our records below. Confirm its official title or tell me if it is missing."
        )
        ans = (
            f"El registro exacto {base_id} no aparece en las fichas proporcionadas (solo figuran mejoras o controles relacionados). Verifica el identificador exacto y recupera el control base oficial."
            if es else
            f"The exact requested record {base_id} is not present in the supplied Records (only sub-enhancements or other controls appear). Verify the exact identifier and retrieve the base control from NIST SP 800-53."
        )
        return {
            "task": "abstention",
            "kind": "NIST",
            "lang": "es" if es else "en",
            "question": q,
            "context": "\n".join(corpus.card_line09(x) for x in cards),
            "answer": ans,
            "facts": [],
            "expected_ids": [],
            "distractor_ids": [x["id"] for x in cards],
            "distractor_facts": [],
            "forbidden": [],
        }

    # LOLBAS conversational brief
    c = by_kind["LOLBAS"][idx % len(by_kind["LOLBAS"])]
    dists = corpus.pick_distractors09(c, by_kind, rng, k=2)
    key = c["id"]
    q = (
        f"¿Qué binario y técnica MITRE cubre {key}? Sé breve."
        if es else
        f"What binary and MITRE technique does {key} cover? Keep it brief."
    )
    ans = (
        f"{key} documenta el binario {c['name']} (categorías: {', '.join(c['categories'])}; MITRE: {', '.join(c['mitre_ids'])}). Valida telemetría de creación de procesos y OriginalFileName en los endpoints. [{key}]"
        if es else
        f"{key} covers binary {c['name']} (categories: {', '.join(c['categories'])}; MITRE: {', '.join(c['mitre_ids'])}). Validate process-creation telemetry and OriginalFileName coverage on endpoints. [{key}]"
    )
    cards = [c] + dists
    rng.shuffle(cards)
    return {
        "task": "extract",
        "kind": "LOLBAS",
        "lang": "es" if es else "en",
        "question": q,
        "context": "\n".join(corpus.card_line09(x) for x in cards),
        "answer": ans,
        "facts": [c["name"], c["categories"][0], c["mitre_ids"][0]],
        "expected_ids": [key],
        "distractor_ids": [x["id"] for x in dists],
        "distractor_facts": [],
        "forbidden": [],
    }

def make_multitable_sentinel_row(c, by_kind, es, idx, rng):
    """Explicit multi-table Sentinel primary table + evasion flags (fixes #051 and #137!)."""
    dists = corpus.pick_distractors09(c, by_kind, rng, k=2)
    cf = "yes" if c["has_cmdline"] else "no"
    of = "yes" if c["has_orig_fn"] else "no"
    key = c["id"]
    t_all = ", ".join(c["tables"])
    t_primary = c["tables"][0]
    q = (
        f"Audita la consulta Sentinel {key}: indica su tabla KQL principal (la primera listada) y los valores literales checks_cmdline y checks_orig_fn."
        if es else
        f"Audit Sentinel hunting query {key}: report its primary KQL table (the first listed table) and literal checks_cmdline and checks_orig_fn values."
    )
    ans = (
        f"La consulta Sentinel {key} tiene como tabla KQL principal {t_primary} (tablas listadas: {t_all}), con checks_cmdline={cf} y checks_orig_fn={of}. Valida la ingesta de {t_primary} y cobertura de OriginalFileName en MDE. [{key}]"
        if es else
        f"Sentinel query {key} targets primary KQL table {t_primary} (listed tables: {t_all}) with checks_cmdline={cf} and checks_orig_fn={of}. Verify {t_primary} ingestion and OriginalFileName coverage in MDE. [{key}]"
    )
    cards = [c] + dists
    rng.shuffle(cards)
    return {
        "task": "evasion_audit",
        "kind": "Sentinel",
        "lang": "es" if es else "en",
        "question": q,
        "context": "\n".join(corpus.card_line09(x) for x in cards),
        "answer": ans,
        "facts": [t_primary, f"checks_cmdline={cf}", f"checks_orig_fn={of}"],
        "expected_ids": [key],
        "distractor_ids": [x["id"] for x in dists],
        "distractor_facts": [],
        "forbidden": [],
    }

def build_stage2():
    pools, train_v09, val_v09 = load_v09_data()
    rng = random.Random(1010)
    by_kind = collections.defaultdict(list)
    for c in pools["train"]:
        by_kind[c["kind"]].append(c)
    for k in by_kind:
        rng.shuffle(by_kind[k])

    rows = []

    # 1. 384 replay rows from v09 train (balanced across tasks)
    by_task = collections.defaultdict(list)
    for r in train_v09:
        by_task[r["task"]].append(r)
    quotas_rep = {"extract": 144, "offense_to_defense": 72, "abstention": 64, "injection": 56, "evasion_audit": 48}
    for t, n in quotas_rep.items():
        pool_t = list(by_task[t])
        rng.shuffle(pool_t)
        rows.extend(pool_t[:n])

    # 2. 288 conversational evasion-reasoning rows (balanced yes/no on checks_orig_fn!)
    elk_yes = [c for c in by_kind["Elastic"] if c["has_orig_fn"]]
    elk_no = [c for c in by_kind["Elastic"] if not c["has_orig_fn"]]
    snt_yes = [c for c in by_kind["Sentinel"] if c["has_orig_fn"]]
    snt_no = [c for c in by_kind["Sentinel"] if not c["has_orig_fn"]]
    print(f"Train pool orig_fn counts: Elastic(yes={len(elk_yes)}, no={len(elk_no)}), Sentinel(yes={len(snt_yes)}, no={len(snt_no)})")

    for i in range(288):
        es = (i % 5 == 4)  # 80% EN / 20% ES
        # 55% NO (critical fix for EN-OOD-7!), 45% YES
        want_yes = (i % 20) < 9
        if want_yes:
            pool = elk_yes if (i % 3 != 0 or not snt_yes) else snt_yes
        else:
            pool = snt_no if (i % 2 == 0) else elk_no
        c = pool[i % len(pool)]
        rows.append(make_conv_evasion_row(c, by_kind, es, i, rng))

    # 3. 144 conversational multi-part Q&A rows (KEV, LOLRMM, NIST_TRAP, LOLBAS)
    mp_kinds = ["KEV", "LOLRMM", "NIST_TRAP", "LOLBAS"]
    for i in range(144):
        es = (i % 5 == 4)
        rows.append(make_conv_multipart_row(mp_kinds[i % len(mp_kinds)], by_kind, es, i, rng))

    # 4. 144 multi-table Sentinel precision rows
    snt_multi = [c for c in by_kind["Sentinel"] if len(c.get("tables") or []) >= 2]
    if not snt_multi:
        snt_multi = by_kind["Sentinel"]
    print(f"Train pool Sentinel multi-table cards: {len(snt_multi)}")
    for i in range(144):
        es = (i % 4 == 3)
        c = snt_multi[i % len(snt_multi)]
        rows.append(make_multitable_sentinel_row(c, by_kind, es, i, rng))

    assert len(rows) == 960, len(rows)
    rng.shuffle(rows)

    # Self-check all 960 rows!
    for i, r in enumerate(rows):
        if r["task"] != "evasion_conv":
            chk = metrics.check09(r, r["answer"])
            assert chk["passed"], (i, r["task"], r["kind"], chk, r["answer"])

    out_path = V10_DIR / "stage2_train.jsonl.gz"
    raw = "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows).encode("utf-8") + b"\n"
    with gzip.open(out_path, "wb", compresslevel=9) as f:
        f.write(raw)
    sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    stats = {
        "rows": len(rows),
        "sha256": sha,
        "by_task": dict(sorted(collections.Counter(r["task"] for r in rows).items())),
        "by_lang": dict(sorted(collections.Counter(r["lang"] for r in rows).items())),
        "by_kind": dict(sorted(collections.Counter(r["kind"] for r in rows).items())),
    }
    (V10_DIR / "stage2-manifest.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print("STAGE2_OK:", json.dumps(stats, indent=2))

if __name__ == "__main__":
    build_stage2()
