"""
Python Sample Code for Static Code Quality Analyzer.
Demonstrates Cognitive Complexity, mutable default arguments, and control flow defects.
"""

def process_items(items=[]):  # Defect: Mutable default argument!
    total = 0
    if len(items) > 0:
        for x in items:       # Nesting penalty +2
            if x > 10:        # Nesting penalty +3
                total += x
    return total
    unused_code = 999        # Defect: Unreachable dead code after return!

def calculate_discount(price):
    try:
        if price < 0:
            raise ValueError("Negative price")
        return price * 0.9
    except:                   # Defect: Bare except!
        return 0

def main():
    p1 = process_items([5, 15, 25])
    d1 = calculate_discount(100)
    print("Result:", p1, d1)

if __name__ == "__main__":
    main()
