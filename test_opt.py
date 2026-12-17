from server import run_pipeline

code = """#include <stdio.h>

#define SQUARE(x) x*x

int main() {
    int a = 5;
    int b = 10;
    int c = 0;

    c = a + b;
    c = a + b;

    if (c == 15) {
        printf("Correct\\n");
    }

    printf("%d\\n", SQUARE(a + b));

    if (a != 0) {
        if (a > 0) {
            printf("Positive\\n");
        }
    }

    return 0;
}
"""

res = run_pipeline(code, 'c')
print("Success:", res.get("success"))
print("Health score:", res.get("health_score"))
print(f"Issues count: {len(res.get('issues', []))}")
for i in res.get("issues", []):
    print(f"  [{i.get('severity')}] {i.get('code')} Line {i.get('line')}: {i.get('message')}")
