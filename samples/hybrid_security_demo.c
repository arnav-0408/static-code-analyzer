#include <stdio.h>
#include <stdlib.h>

/*
 * Dynamic Hybrid Security & Canary Showcase
 * 
 * Demonstrates:
 *   1. Dynamic Array Bounds Checking (Variable indexing)
 *   2. Dynamic Heap Allocation Ceiling (malloc with variable size)
 *   3. Dangerous Unbounded Input Replacement (gets -> fgets)
 *   4. Double-Free Protection & Automatic Pointer Nullification
 *   5. Dynamic Memory Leak Tracking (Unfreed heap block)
 */

int main() {
    /* 1. Dynamic Array Bounds: variable index that exceeds array length */
    int arr[5] = {10, 20, 30, 40, 50};
    int index = 12;
    arr[index] = 99;

    /* 2. Dynamic Memory Allocation: ceiling canary & null sentinel */
    int req_size = 500;
    char *buf = malloc(req_size);

    /* 3. Taint Input: dangerous unbounded gets() */
    char user_input[64];
    gets(user_input);

    /* 4. Double-Free: freeing the same pointer twice */
    free(buf);
    free(buf);

    /* 5. Memory Leak: allocated block never freed before exit */
    int *leaked_memory = malloc(128);

    return 0;
}
