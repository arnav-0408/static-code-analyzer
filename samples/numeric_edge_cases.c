#include <stdio.h>
#include <limits.h>

int main() {
    // 1. Signed Integer Overflow (exceeds INT_MAX)
    int max_val = 2147483647;
    int overflow_result = 2147483647 + 1;

    // 2. Unintended Integer Division assigned to float
    float ratio = 1 / 2;
    printf("Ratio = %f\n", ratio);

    // 3. Signed vs Unsigned comparison hazard (-1 < sizeof(int))
    int x = -1;
    if (x < sizeof(int)) {
        printf("This should be true mathematically, but in C it evaluates to FALSE!\n");
    }

    // 4. Narrowing / Truncation overflow
    char small_byte = 300;

    // 5. Large integer literal exceeding 32-bit INT_MAX
    int huge = 3000000000;

    // 6. Algebraic identities and constant folding opportunities
    int a = 10;
    int b = a * 1;
    int c = b + 0;
    int d = 5 * 20;

    printf("Calculations: %d, %d, %d\n", b, c, d);
    return 0;
}
