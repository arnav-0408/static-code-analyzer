/*
 * Clone Demo — Demonstrates Novelty 3 (Semantic Code Clone Detection)
 *
 * Notice:
 * 1. compute_annual_tax & apply_sales_discount have the EXACT same AST structure
 *    with renamed variables and function names (Type-2 Parameterized Clone)!
 * 2. duplicate_alpha & duplicate_beta are identical copies (Type-1 Exact Clone)!
 */

int compute_annual_tax(int raw_income, int tax_bracket) {
    int adjusted = raw_income - 1000;
    if (adjusted > 5000) {
        int final_val = adjusted * tax_bracket;
        return final_val;
    }
    return adjusted;
}

int apply_sales_discount(int original_price, int discount_factor) {
    int adjusted = original_price - 1000;
    if (adjusted > 5000) {
        int final_val = adjusted * discount_factor;
        return final_val;
    }
    return adjusted;
}

int duplicate_alpha(int x) {
    int y = x * 2;
    return y + 10;
}

int duplicate_beta(int x) {
    int y = x * 2;
    return y + 10;
}

int main(void) {
    int t = compute_annual_tax(6000, 2);
    int d = apply_sales_discount(6000, 2);
    int a = duplicate_alpha(5);
    int b = duplicate_beta(5);
    return 0;
}
