import server
import json

samples = {
    "1_vars": """#include <stdio.h>

int main() {
    int x;
    int unused = 100;
    int y = 10;

    if (x > 5) {
        printf("%d\\n", y);
    }

    int result = y * 2;

    return 0;
}
""",
    "2_mem": """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    char *p = malloc(100);

    strcpy(p, "Hello World");

    printf("%s\\n", p);

    char *q = p;
    free(p);

    printf("%s\\n", q);

    int *arr = malloc(50 * sizeof(int));

    return 0;
}
""",
    "3_str": """#include <stdio.h>
#include <string.h>

int main() {
    char name[10];

    gets(name);

    char greeting[15];
    strcpy(greeting, "Hello ");
    strcat(greeting, name);

    printf("%s\\n", greeting);

    return 0;
}
""",
    "4_logic": """#include <stdio.h>

int main() {
    int age = 17;
    int marks = 45;

    if (age = 18) {
        printf("Adult\\n");
    }

    if (marks > 40);
    {
        printf("Pass\\n");
    }

    if (age > 100 && age < 0) {
        printf("Impossible age\\n");
    }

    return 0;
}
""",
    "5_loops": """#include <stdio.h>

int main() {
    int arr[1000];

    for (int i = 0; i < 1000; i++) {
        arr[i] = i * 2;
    }

    for (int i = 0; i < 1000; i++) {
        for (int j = 0; j < 1000; j++) {
            printf("%d ", arr[i] * arr[i]);
        }
    }

    for (int i = 0; i < 1000; i++) {
        int x = 10 * 20;
        printf("%d ", x);
    }

    return 0;
}
""",
    "6_div_ret": """#include <stdio.h>

int divide(int a, int b) {
    if (b < 0) {
        return a / b;
    }

    return a / (b - b);
}

int getValue(int x) {
    if (x > 0) {
        return x * 2;
    }
}

int main() {
    int n = divide(10, 5);
    printf("%d\\n", n);

    getValue(-1);

    return 0;
}
""",
    "7_ptrs": """#include <stdio.h>
#include <stdlib.h>

int main() {
    int arr[5] = {1, 2, 3, 4, 5};

    for (int i = 0; i <= 5; i++) {
        printf("%d\\n", arr[i]);
    }

    int *p = NULL;
    *p = 10;

    int *q = malloc(sizeof(int));
    *q = 20;

    free(q);
    free(q);

    return 0;
}
""",
    "8_macro_opt": """#include <stdio.h>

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
}

for name, code in samples.items():
    print(f"\n==================== {name} ====================")
    res = server.run_pipeline(code)
    print("Success:", res.get("success"), "Error:", res.get("error"))
    print(f"Issues count: {len(res.get('issues', []))}")
    for iss in res.get("issues", []):
        print(f"  [{iss['code']}] L{iss['line']} ({iss['category']}): {iss['title']} - {iss['message']}")
    af = res.get("autofix", {})
    print(f"Autofix: applied={af.get('fixes_applied')}, diff_len={len(af.get('diff', ''))}")
    if af.get('fixes'):
        print(f"  Fixes: {af.get('fixes')}")
