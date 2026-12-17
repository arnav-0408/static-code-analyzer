import sys
sys.stdout.reconfigure(encoding='utf-8')
from server import run_pipeline

sample = r'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SQUARE(x) x*x

int factorial(int n) {
    if (n <= 1) return 1;
    return n * factorial(n - 1);
}

int main() {
    int a = 5;
    int b = 0;
    int arr[3] = {1, 2, 3};

    printf("Result = %d\n", a / b);
    printf("Value = %d\n", arr[5]);

    if (a = 5) {
        printf("a is 5\n");
    }

    printf("SQUARE(a+b) = %d\n", SQUARE(a + b));

    int c = a + b;
    c = a + b;
    if (c == 15) {
        printf("Correct\n");
    }

    int *buf = malloc(100 * sizeof(int));
    buf[0] = 42;

    for (int i = 0; i < 100; i++) {
        for (int j = 0; j < 100; j++) {
            printf("%d ", i * j);
        }
    }

    free(buf);
    free(buf);

    return 0;
}
'''

try:
    r = run_pipeline(sample)
    print('SUCCESS:', r.get('success'))
    print('Score:', r.get('health_score'))
    print('Issues:', len(r.get('issues', [])))
    print('Scores:', r.get('scores', {}))
    print()
    for i in r.get('issues', []):
        print(f"  [{i['severity']}] {i['code']} L{i['line']}: {i['message'][:100]}")
    print()
    af = r.get('autofix', {})
    print(f"Auto-fix: {af.get('fixes_applied', 0)} fixes applied")
except Exception as e:
    import traceback
    traceback.print_exc()
