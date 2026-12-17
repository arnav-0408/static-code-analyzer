import server

with open('samples/numeric_edge_cases.c', 'r', encoding='utf-8') as f:
    code = f.read()

res = server.run_pipeline(code)
print("Pipeline Success:", res["success"])
print("Total Issues:", len(res["issues"]))
for i in res["issues"]:
    print(f"  [{i['code']}] L{i['line']}: {i['title']} - {i['message']}")

print("\n--- Compiler 6 Phases ---")
phases = res["compiler_phases"]["phases"]
for p in phases:
    print(f"  * {p['name']}: {p['status']}")
    if "three_address_code" in p:
        print(f"    Raw TAC Count: {p['instructions_count']}")
        print(f"    Sample TAC: {p['three_address_code'][:4]}")
    if "stats" in p:
        print(f"    Optimized TAC Stats: {p['stats']}")
    if "assembly_code" in p:
        asm_lines = p['assembly_code'].splitlines()
        print(f"    Target ASM Lines: {len(asm_lines)}")

print("\n--- Auto-Fix Results ---")
print("Fixes applied:", len(res["autofix"]["fixes"]))
for fix in res["autofix"]["fixes"]:
    print(f"  Fix {fix['code']} at line {fix['line']}: {fix['description']}")

if res["autofix"]["diff"]:
    print("\n--- Diff Preview ---")
    print(res["autofix"]["diff"][:500])
