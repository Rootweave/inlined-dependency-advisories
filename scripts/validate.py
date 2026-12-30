"""Every record in data/records.json against the OSV schema (exit 1 on the first invalid one).
Usage: python3 -I scripts/validate.py SCHEMA.json data/records.json"""
import json, sys
import jsonschema

schema = json.load(open(sys.argv[1]))
validator = jsonschema.Draft202012Validator(schema)
records = json.load(open(sys.argv[2]))
bad = [(r.get("id"), e.message) for r in records for e in list(validator.iter_errors(r))[:1]]
for rid, msg in bad[:10]:
    print(f"{rid}: {msg[:300]}")
print(f"{len(records)} records, {len(bad)} invalid")
sys.exit(1 if bad else 0)
