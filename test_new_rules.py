import server

code = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    // 1. MEM-008: Freeing stack variable
    int stack_val = 42;
    free(&stack_val);

    // 2. MEM-009: sizeof(pointer) in malloc
    int *p = malloc(10);
    int *buf = malloc(sizeof(p));

    // 3. STR-004: String equality using == instead of strcmp
    char *user = "guest";
    if (user == "admin") {
        printf("Admin\\n");
    }

    // 4. SEC-007: Missing & in scanf
    int input_num;
    scanf("%d", input_num);

    // 5. UB-001: Unsequenced modification
    int i = 0;
    i = i++;

    return 0;
}"""

res = server.run_pipeline(code)
print("Detected issues count:", len(res.get("issues", [])))
codes = [iss["code"] for iss in res.get("issues", [])]
for iss in res.get("issues", []):
    print(f"  [{iss['code']}] L{iss['line']} ({iss['category']}): {iss['title']}")

print("\n--- Testing Target Rules Detected ---")
for target in ["MEM-008", "MEM-009", "STR-004", "SEC-007", "UB-001"]:
    print(f"  {target}: {'PASS' if target in codes else 'FAIL'}")

af = res.get("autofix", {})
print("\n--- Auto-Fix Applied ---")
print("Fixes applied:", len(af.get("fixes", [])))
for fix in af.get("fixes", []):
    print(f"  [{fix['code']}] L{fix['line']}: {fix['description']}")
print("\nUnified diff:\n", af.get("diff"))
