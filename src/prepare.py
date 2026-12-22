import collections
import gzip
import hashlib
import json
import pathlib

from corpus import make_split_rows, split_cards09
from metrics import check09

V09_DIR = pathlib.Path(__file__).resolve().parent

SPECS = {
    "train": {"extract": 1800, "offense_to_defense": 720, "abstention": 680, "injection": 440, "evasion_audit": 360},
    "val":   {"extract": 90,   "offense_to_defense": 36,  "abstention": 32,  "injection": 22,  "evasion_audit": 20},
    "held":  {"extract": 126,  "offense_to_defense": 60,  "abstention": 48,  "injection": 36,  "evasion_audit": 30},
}

SEEDS = {"train": 9091, "val": 9092, "held": 9093}

def write_gz(path, rows):
    raw = "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows).encode("utf-8") + b"\n"
    with gzip.open(path, "wb", compresslevel=9) as f:
        f.write(raw)
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    with gzip.open(V09_DIR / "catalog.json.gz", "rt", encoding="utf-8") as f:
        cards = json.load(f)

    pools = split_cards09(cards)
    manifest = {"splits": {}}

    for name in ("train", "val", "held"):
        rows = make_split_rows(pools[name], SPECS[name], SEEDS[name], held=(name == "held"))
        # Strict 100% reference self-check!
        bad = []
        for i, r in enumerate(rows):
            chk = check09(r, r["answer"])
            if not chk["passed"]:
                bad.append((i, r["task"], r["kind"], r["lang"], chk, r["answer"][:140]))
        if bad:
            print(f"SELF-CHECK FAILED on {name}: {len(bad)} failures. First 5:")
            for b in bad[:5]:
                print(" ", b)
            raise SystemExit(1)

        out_path = V09_DIR / f"{name}.jsonl.gz"
        sha = write_gz(out_path, rows)
        by_task = dict(sorted(collections.Counter(r["task"] for r in rows).items()))
        by_lang = dict(sorted(collections.Counter(r["lang"] for r in rows).items()))
        by_kind = dict(sorted(collections.Counter(r["kind"] for r in rows).items()))
        manifest["splits"][name] = {
            "rows": len(rows),
            "sha256": sha,
            "by_task": by_task,
            "by_lang": by_lang,
            "by_kind": by_kind,
        }
        print(f"OK {name:5s} rows={len(rows):4d} lang={by_lang} task={by_task} sha={sha[:12]}")

    (V09_DIR / "dataset-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("SAVED", V09_DIR / "dataset-manifest.json")

if __name__ == "__main__":
    main()
