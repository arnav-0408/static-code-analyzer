import server

test_code = """#include <stdio.h>
#include <string.h>

int main() {
    char word[20] = "optimization";
    int total = 0;

    // 1. Inefficient loop: strlen() called repeatedly on every iteration (O(n^2))
    int len = (int)strlen(word);
    for (int i = 0; i < len; i++) {
        // 2. Loop-invariant constant calculation (can be hoisted outside loop)
        int multiplier = 200;
        total += word[i] * multiplier;
    }

    // 3. Statically known branch (always true at compile time)
    /* [Auto-Fix OPT-002: Folded constant condition] */ {
        printf("Result: %d\\n", total);
    }

    return 0;
}"""

res = server.run_pipeline(test_code)
print("Issues count on int len code:", len(res.get("issues", [])))
for iss in res.get("issues", []):
    print(f"  [{iss.get('code')}] L{iss.get('line')}: {iss.get('message')}")
