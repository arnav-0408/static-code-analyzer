/*
 * Clean C Sample Code
 * Well-structured, fully documented, snake_case naming, zero dead code.
 */

int add_numbers(int first_val, int second_val) {
    int sum = first_val + second_val;
    return sum;
}

int calculate_factorial(int n) {
    if (n <= 1) {
        return 1;
    }
    int result = 1;
    for (int i = 2; i <= n; i++) {
        result = result * i;
    }
    return result;
}

int main(void) {
    int a = 5;
    int b = 10;
    int sum = add_numbers(a, b);
    int fact = calculate_factorial(sum);
    return 0;
}
