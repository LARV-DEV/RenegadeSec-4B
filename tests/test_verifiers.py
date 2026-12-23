import base64
import pathlib
import sys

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
