/*
 * Buggy C Sample Code
 * Contains uninitialized variable, unreachable code, missing returns,
 * camelCase naming, unused variables, and magic numbers.
 */

int processNumbers(int inputVal) {
    int uninitVar;
    int total = inputVal + uninitVar;
    int unusedCounter = 100;

    if (total > 500) {
        return total;
        int deadVar = 999;
        deadVar = deadVar + 1;
    }

    /* Missing return statement for non-void function! */
}

int calculateTotal(int basePrice) {
    int taxRate = 18;
    return basePrice * taxRate;
}

int main(void) {
    int result = processNumbers(42);
    int finalPrice = calculateTotal(250);
    return 0;
}
