import base64
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "app"))

from verifiers import (
    BUILTIN_ATTACK,
    safe_decode_ps_enc,
    suggest_attack_candidates,
    validate_sigma_yaml_blocks,
    verify_and_annotate_attack_ids,
)


def test_attack_stix_catches_lsass_sibling_mismatch():
    # Exact failure mode observed on 4B closed-book: T1003.002 or T1003.005 instead of T1003.001 for LSASS Memory
    bad_ans = "**T1003.002 — OS Credential Dumping: LSASS Memory** (tácticas: `credential-access`)."
    q = 'The attacker abused rundll32.exe with comsvcs.dll MiniDump (#24) to dump lsass.exe process memory.'
    annotated, warns = verify_and_annotate_attack_ids(bad_ans, q, BUILTIN_ATTACK)
    assert warns, "Expected verifier to flag T1003.002 mismatch for LSASS"
    assert "T1003.001" in annotated
    assert "Security Account Manager" in annotated


def test_attack_stix_passes_exact_lsass_id():
    good_ans = "**T1003.001 — OS Credential Dumping: LSASS Memory** (tactic: `credential-access`)."
    q = "Dump lsass.exe with comsvcs.dll MiniDump"
    annotated, warns = verify_and_annotate_attack_ids(good_ans, q, BUILTIN_ATTACK)
    assert warns == []
    assert annotated == good_ans


def test_attack_pre_enrichment_candidates():
    q = "Extrae los IDs de MITRE ATT&CK: rundll32.exe con comsvcs.dll MiniDump sobre lsass.exe"
    cands = suggest_attack_candidates(q, BUILTIN_ATTACK)
    joined = "\n".join(cands)
    assert "[T1003.001]" in joined
    assert "[T1218.011]" in joined


def test_sigma_yaml_strict_rejects_duplicate_keys():
    dup_yaml = """```yaml
title: Duplicate Key Rule
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'comsvcs.dll'
    CommandLine|contains: 'MiniDump'
  condition: selection
```"""
    res = validate_sigma_yaml_blocks(dup_yaml)
    assert len(res) == 1
    assert res[0][0] is False
    assert "Duplicate YAML key" in res[0][1]


def test_sigma_yaml_strict_accepts_valid_rule():
    good_yaml = """```yaml
title: LSASS Memory Dump via rundll32.exe
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    OriginalFileName: rundll32.exe
    CommandLine|contains|all:
      - comsvcs.dll
      - MiniDump
  condition: selection
falsepositives:
  - Legitimate crash diagnostics
level: high
```"""
    res = validate_sigma_yaml_blocks(good_yaml)
    assert res == [(True, "STRICT_YAML_OK")]


def test_safe_offline_base64_utf16le_decoder():
    b64 = base64.b64encode("Write-Host 'SOC_TEST_OK'".encode("utf-16le")).decode()
    hits = safe_decode_ps_enc(f"powershell.exe -nop -enc {b64}")
    assert len(hits) == 1
    assert hits[0][1] == "UTF-16LE"
    assert hits[0][2] == "Write-Host 'SOC_TEST_OK'"


@pytest.mark.parametrize("bad_ans", [
    "T1003.005 - LSASS Memory. The attacker steals credentials.",
    "T1003.002 - LSASS Memory. Alert the security team.",
])
def test_attack_mismatch_not_hidden_by_common_words(bad_ans):
    annotated, warns = verify_and_annotate_attack_ids(bad_ans, "comsvcs.dll MiniDump on lsass.exe", BUILTIN_ATTACK)
    assert warns
    assert "T1003.001" in annotated


@pytest.mark.parametrize("query, ans", [
    ("dump lsass and reg save hklm\\sam", "T1003.002 (SAM): alert the security team."),
    ("lsass and mscash", "T1003.005: cached credentials (DCC2)."),
])
def test_attack_id_supported_by_the_question_is_not_corrected(query, ans):
    assert verify_and_annotate_attack_ids(ans, query, BUILTIN_ATTACK) == (ans, [])


@pytest.mark.parametrize("query, ans", [
    ("comsvcs.dll MiniDump on lsass.exe", "T1003.005 \u2014 LSASS Memory. Reference ID: T1003.001."),
    ("lsass and mscash", "T1003.005 - OS Credential Dumping: LSASS Memory"),
])
def test_attack_wrong_label_is_corrected_even_if_both_ids_are_expected(query, ans):
    _, warns = verify_and_annotate_attack_ids(ans, query, BUILTIN_ATTACK)
    assert warns == ["Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.001 (LSASS Memory)"]


def test_attack_scattered_words_are_not_the_official_name():
    ans = "T1003.005 steals credentials from lsass with minidump. Cached copies stay in the domain store."
    _, warns = verify_and_annotate_attack_ids(ans, "comsvcs.dll MiniDump on lsass.exe", BUILTIN_ATTACK)
    assert warns == ["Mismatch: T1003.005 (Cached Domain Credentials) -> corrected to T1003.001 (LSASS Memory)"]


@pytest.mark.parametrize("ans", [
    "- T1003.001 LSASS Memory\n- T1003.002 SAM hive",
    "SAM (T1003.002)\nLSASS Memory (T1003.001)",
    "SAM: T1003.002, LSASS Memory: T1003.001",
])
def test_attack_two_correct_siblings_are_not_corrected(ans):
    assert verify_and_annotate_attack_ids(ans, "lsass dump and SAM hive", BUILTIN_ATTACK) == (ans, [])


def test_attack_official_name_on_another_line_is_accepted():
    ans = "ID: T1003.002\nName: Security Account Manager"
    assert verify_and_annotate_attack_ids(ans, "lsass dump, then SAM", BUILTIN_ATTACK) == (ans, [])


def test_attack_offline_fallback_never_claims_real_id_is_fake():
    ans = "Brute force maps to T1110."
    annotated, warns = verify_and_annotate_attack_ids(ans, "ssh brute force", BUILTIN_ATTACK)
    assert annotated == ans
    assert "Unverified" in warns[0]


def test_attack_full_map_still_flags_unknown_id():
    full = {**BUILTIN_ATTACK, "T1110": ("Brute Force", "credential-access")}
    _, warns = verify_and_annotate_attack_ids("Maps to T9999.", "x", full)
    assert warns == ["Unknown ATT&CK ID T9999"]


@pytest.mark.parametrize("tail, expected", [
    ("", "Sigma 'detection' has no 'condition'"),
    ('  condition: " "\n', "Sigma 'detection' has no 'condition'"),
    ('  condition: [selection, " "]\n', "Sigma 'detection' has no 'condition'"),
    ("  condition: selection_x\n", "Sigma condition uses undefined selection(s): selection_x"),
    ("  condition: 1 of selection* and not filter\n", "Sigma condition uses undefined selection(s): filter"),
    ("  condition: [selection, missing]\n", "Sigma condition uses undefined selection(s): missing"),
])
def test_sigma_condition_is_checked(tail, expected):
    rule = "title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: a\n" + tail
    assert validate_sigma_yaml_blocks(f"```yaml\n{rule}```") == [(False, expected)]


def test_sigma_condition_accepts_wildcards_and_them():
    rule = "title: x\nlogsource:\n  product: windows\ndetection:\n  sel_a:\n    Image: a\n  sel_b:\n    Image: b\n  condition: "
    for cond in ("all of sel_*", "1 of them", "sel_a and not sel_b", "[sel_a, sel_b]"):
        assert validate_sigma_yaml_blocks(f"```yaml\n{rule}{cond}\n```") == [(True, "STRICT_YAML_OK")]


@pytest.mark.parametrize("flag", ["-e", "-ec", "-en", "-enco", "-encoded", "-EncodedCommand", "/enc"])
def test_decoder_accepts_every_powershell_flag_form(flag):
    b64 = base64.b64encode("whoami /all".encode("utf-16le")).decode()
    assert [h[2] for h in safe_decode_ps_enc(f"powershell.exe -nop {flag} {b64}")] == ["whoami /all"]


def test_decoder_ignores_flag_inside_a_word():
    assert safe_decode_ps_enc("install some-e QUJDREVGR0hJSktMTU5P") == []
