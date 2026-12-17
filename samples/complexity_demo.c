/*
 * Complexity Demo — Demonstrates Novelty 1 (Cognitive vs Cyclomatic Complexity)
 *
 * Notice:
 * 1. deeply_nested_logic: Moderate cyclomatic (4) but HIGH cognitive complexity (6+)
 *    due to nesting penalties!
 * 2. flat_boolean_logic: Cyclomatic complexity (3) but LOW cognitive complexity (1)
 *    because the human brain parses linear boolean sequences without mental stack frames!
 */

int deeply_nested_logic(int a, int b, int c) {
    int score = 0;
    if (a > 0) {                     /* +1 */
        if (b > 10) {                /* +2 (nesting penalty) */
            while (c > 0) {          /* +3 (nested loop penalty) */
                score = score + c;
                c = c - 1;
            }
        } else {                     /* +1 */
            score = score - 1;
        }
    }
    return score;
}

int flat_boolean_logic(int a, int b, int c) {
    /* Cyclomatic complexity counts 3 branches, but Cognitive Complexity is only 1! */
    if (a > 0 && b > 0 && c > 0) {
        return 1;
    }
    return 0;
}

int main(void) {
    int r1 = deeply_nested_logic(1, 15, 5);
    int r2 = flat_boolean_logic(1, 2, 3);
    return 0;
}
