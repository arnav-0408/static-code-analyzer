#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int process_data(int count) {
    // 1. Memory Safety: Freeing stack variable (MEM-008)
    int local_flag = 1;
    if (count < 0) {
        free(&local_flag);
        return -1;
    }

    // 2. Memory Safety: Incorrect sizeof(pointer) allocation (MEM-009)
    int *data = malloc(sizeof(data));

    // 3. String Safety: Comparing string with == instead of strcmp (STR-004)
    char *role = "guest";
    if (role == "admin") {
        printf("Access Granted\n");
    }

    // 4. Security: Missing address-of & in scanf (SEC-007)
    int user_input;
    scanf("%d", user_input);

    // 5. Undefined Behavior: Unsequenced modification (UB-001)
    int step = 0;
    step = step++;

    // 6. Logic Bug: Assignment in condition instead of equality (BUG-001)
    if (count = 5) {
        printf("Count reset\n");
    }

    // 7. Logic Bug: Accidental semicolon causing empty if body (BUG-002)
    if (step > 10); {
        printf("Step high\n");
    }

    // 8. Optimization: Inefficient loop with repeated strlen() & loop-invariant math
    char text[20] = "demo";
    int total = 0;
    for (int i = 0; i < strlen(text); i++) {
        int factor = 10 * 20; // Constant arithmetic inside loop (OPT-009)
        total += text[i] * factor;
    }

    // 9. Numeric Hazard: Integer division assigned to float (NUM-008)
    float ratio = 1 / 2;

    return total;
}

int main() {
    process_data(10);
    return 0;
}
