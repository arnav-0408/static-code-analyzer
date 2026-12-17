import re
from checklist import CHECKLIST_ITEMS

catalog_codes = {r.id for r in CHECKLIST_ITEMS}
print(f"Checklist rules in catalog: {len(catalog_codes)}")

with open('analysis.py', encoding='utf-8') as f:
    analysis_src = f.read()

with open('type_checker.py', encoding='utf-8') as f:
    tc_src = f.read()

with open('server.py', encoding='utf-8') as f:
    server_src = f.read()

all_src = analysis_src + "\n" + tc_src + "\n" + server_src
emitted_codes = set(re.findall(r'code=[\"\']([A-Z0-9\-]+)[\"\']', all_src))
print(f"Emitted codes across backend: {len(emitted_codes)}")

missing = catalog_codes - emitted_codes
print(f"\nCodes in catalog not actively emitted by analyzers ({len(missing)}):")
for c in sorted(missing):
    rule = next((r for r in CHECKLIST_ITEMS if r.id == c), None)
    sec = rule.section if rule else "?"
    cat = rule.category if rule else "?"
    title = rule.title if rule else "?"
    print(f"  [{c}] (Sec {sec} - {cat}): {title}")

# Also check codes emitted by analyzers that are NOT in catalog
extra = emitted_codes - catalog_codes
print(f"\nCodes emitted by analyzers but not in catalog ({len(extra)}):")
for c in sorted(extra):
    print(f"  [{c}]")
