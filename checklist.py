"""
Checklist & Rule Catalog — Comprehensive Static Code Quality Analyzer
Full specification and taxonomical mapping for all C error detection & optimization categories:

Section 1: Complete Error-Detection Checklist
  A. Syntax and compilation errors
  B. Type and declaration errors
  C. Uninitialized and invalid data
  D. Pointer and memory errors
  E. Undefined behavior and dangerous operations
  F. Array and string errors
  G. Integer, arithmetic, and numerical errors
  H. Control-flow and logic bugs
  I. Input validation and error handling
  J. Security vulnerabilities
  K. Files, resources, and operating-system interactions
  L. Functions, APIs, and recursion
  M. Concurrency and multithreading
  N. Portability and standards compliance
  O. Code-quality and maintainability issues

Section 2: Optimization Checklist
  A. Time-complexity optimization
  B. Redundant computation
  C. Loop optimization
  D. Memory optimization
  E. String and I/O optimization
  F. Algorithm and data-structure improvements
  G. Compiler and low-level optimization opportunities
  H. CPU and cache efficiency
  I. API and library usage optimization
  J. Readability and maintainability improvements
  K. Portability and build optimization

Includes suppression handling (// NOLINT, // @suppress(RULE_ID)),
severity-confidence calibration, and auto-fix classification.
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set, Tuple


@dataclass
class ChecklistItem:
    id: str
    section: str            # e.g., "1.A", "1.D", "2.A"
    category: str           # e.g., "Syntax", "Memory", "Security", "Optimization"
    title: str
    description: str
    severity: str           # "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
    confidence: str         # "HIGH", "MEDIUM", "LOW"
    auto_fix_status: str    # "Safe auto-fix", "Suggested fix", "Manual review", "No fix available"
    standard_ref: str       # e.g., "C99 §6.5", "CWE-190", "CERT INT32-C"
    example_bad: str
    example_good: str
    explanation: str


# ================================================================ #
#  Master Checklist Catalog
# ================================================================ #

CHECKLIST_ITEMS: List[ChecklistItem] = [
    # ── 1.A Syntax and compilation errors ───────────────────────
    ChecklistItem(
        id="SYN-001", section="1.A", category="Syntax",
        title="Missing semicolon or malformed statement",
        description="A statement is missing a terminating semicolon or contains malformed syntax.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.8",
        example_bad="printf(\"Hello\")\nreturn 0;",
        example_good="printf(\"Hello\");\nreturn 0;",
        explanation="C grammar requires statement terminators; missing semicolons halt compilation."
    ),
    ChecklistItem(
        id="SYN-002", section="1.A", category="Syntax",
        title="Missing or mismatched braces/brackets",
        description="Mismatched parentheses, braces, or brackets disrupt code block boundaries.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="C99 §5.1.1.3",
        example_bad="if (a > 0) { printf(\"pos\");",
        example_good="if (a > 0) { printf(\"pos\"); }",
        explanation="Unclosed delimiters alter scoping and trigger fatal parser syntax errors."
    ),
    ChecklistItem(
        id="LEX-001", section="1.A", category="Lexical",
        title="Invalid character or unterminated string literal",
        description="Lexer encountered an invalid token or unclosed string literal.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="C99 §6.4.5",
        example_bad='char *s = "unterminated;',
        example_good='char *s = "terminated";',
        explanation="Unterminated string literals consume tokens until EOF, causing catastrophic syntax errors."
    ),
    ChecklistItem(
        id="MAC-001", section="1.A", category="Syntax",
        title="Macro parameter operator precedence hazard",
        description="Macro replacement list contains unparenthesized parameters or expression.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CERT PRE01-C / PRE02-C",
        example_bad="#define SQUARE(x) x*x",
        example_good="#define SQUARE(x) ((x)*(x))",
        explanation="Calling SQUARE(a + b) expands to a + b * a + b instead of (a+b)*(a+b)."
    ),

    # ── 1.B Type and declaration errors ─────────────────────────
    ChecklistItem(
        id="TYP-001", section="1.B", category="Type System",
        title="Incompatible pointer type assignment",
        description="Assigning incompatible pointer types without an explicit cast.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="C99 §6.5.16.1",
        example_bad="int *p = (float*)q;",
        example_good="int *p = (int*)q;",
        explanation="Pointer type mismatch violates strict aliasing and can cause misaligned memory access."
    ),
    ChecklistItem(
        id="TYP-002", section="1.B", category="Type System",
        title="Discarding const qualifier",
        description="Assigning const pointer to non-const pointer loses read-only guarantee.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="C99 §6.7.3 / CERT EXP05-C",
        example_bad="const char *c = \"hi\"; char *p = c;",
        example_good="const char *c = \"hi\"; const char *p = c;",
        explanation="Discarding const allows accidental writes to read-only memory (causing SIGSEGV)."
    ),
    ChecklistItem(
        id="SEM-001", section="1.B", category="Semantic",
        title="Missing or incompatible return value",
        description="Function declares non-void return type but exits without returning a value.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.9.1 / CWE-398",
        example_bad="int getValue(int x) { if (x > 0) return x; }",
        example_good="int getValue(int x) { if (x > 0) return x; return 0; }",
        explanation="Reaching the end of a non-void function results in undefined behavior if caller uses the result."
    ),

    # ── 1.C Uninitialized and invalid data ──────────────────────
    ChecklistItem(
        id="DFA-002", section="1.C", category="Data Flow",
        title="Reading uninitialized local variable or array",
        description="Variable is read on a control-flow path before receiving a value.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.7.8 / CWE-457 / CERT EXP33-C",
        example_bad="int x; if (x > 5) { ... }",
        example_good="int x = 0; if (x > 5) { ... }",
        explanation="Uninitialized stack variables contain indeterminate garbage values leading to UB."
    ),
    ChecklistItem(
        id="PTR-001", section="1.C", category="Memory Safety",
        title="Returning address of local stack variable",
        description="Returning pointer to automatic local variable whose lifetime ends at function return.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="C99 §6.2.4 / CWE-562 / CERT DCL30-C",
        example_bad="int* getPtr() { int x = 10; return &x; }",
        example_good="void getPtr(int *out) { *out = 10; }",
        explanation="Local stack variables expire upon return; caller dereferences invalidated stack memory."
    ),

    # ── 1.D Pointer and memory errors ───────────────────────────
    ChecklistItem(
        id="MEM-001", section="1.D", category="Memory Safety",
        title="Unchecked malloc / calloc / realloc result",
        description="Allocating memory without verifying if the returned pointer is NULL.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CERT MEM32-C / CWE-252",
        example_bad="char *p = malloc(100); p[0] = 'a';",
        example_good="char *p = malloc(100); if (!p) return -1; p[0] = 'a';",
        explanation="Out-of-memory causes malloc() to return NULL; immediate dereference triggers crash (SIGSEGV)."
    ),
    ChecklistItem(
        id="MEM-002", section="1.D", category="Memory Safety",
        title="Memory leak",
        description="Heap memory allocated via malloc/calloc is never freed before pointer is lost or scope exits.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-401 / CERT MEM31-C",
        example_bad="char *p = malloc(50); return 0;",
        example_good="char *p = malloc(50); ... free(p); return 0;",
        explanation="Unreleased heap memory causes cumulative process exhaustion and system denial of service."
    ),
    ChecklistItem(
        id="MEM-003", section="1.D", category="Memory Safety",
        title="Double-free vulnerability",
        description="Deallocating the same heap pointer more than once.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-415 / CERT MEM30-C",
        example_bad="free(ptr); free(ptr);",
        example_good="free(ptr); ptr = NULL;",
        explanation="Double-free corrupts memory allocator internal chunks, enabling arbitrary code execution exploits."
    ),
    ChecklistItem(
        id="MEM-004", section="1.D", category="Memory Safety",
        title="Null pointer dereference",
        description="Dereferencing a pointer that is known to be NULL or uninitialized.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-476 / CERT EXP34-C",
        example_bad="int *p = NULL; *p = 5;",
        example_good="int *p = NULL; if (p) *p = 5;",
        explanation="Dereferencing NULL triggers immediate segmentation fault or operating system exception."
    ),
    ChecklistItem(
        id="MEM-006", section="1.D", category="Memory Safety",
        title="Dangling pointer access",
        description="Pointer retains the address of a freed heap chunk after free().",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-416",
        example_bad="char *q = p; free(p); printf(\"%s\", q);",
        example_good="free(p); p = NULL; q = NULL;",
        explanation="Accessing dangling pointer reads stale or recycled heap data."
    ),
    ChecklistItem(
        id="MEM-007", section="1.D", category="Memory Safety",
        title="Use-after-free",
        description="Dereferencing or operating on memory that has already been deallocated.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="CWE-416 / CERT MEM30-C",
        example_bad="free(buf); buf[0] = 'x';",
        example_good="/* Do not access buf after free */ free(buf);",
        explanation="Use-after-free allows reading secrets or corrupting newly allocated allocator objects."
    ),
    ChecklistItem(
        id="MEM-008", section="1.D", category="Memory Safety",
        title="Freeing non-heap or stack memory",
        description="Passing pointer to stack variable or automatic array to free().",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="CWE-590 / CERT MEM34-C",
        example_bad="int x = 5; free(&x);",
        example_good="/* Only pass dynamically allocated pointers to free */",
        explanation="Freeing stack memory corrupts heap metadata and causes allocator abort."
    ),
    ChecklistItem(
        id="MEM-009", section="1.D", category="Memory Safety",
        title="Incorrect sizeof(pointer) in allocation or memset",
        description="Using sizeof(ptr) where buffer size or sizeof(*ptr) was intended.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-467 / CERT EXP44-C",
        example_bad="memset(buf, 0, sizeof(buf)); /* where buf is int* */",
        example_good="memset(buf, 0, count * sizeof(int));",
        explanation="sizeof(pointer) returns 4 or 8 bytes, leaving the rest of the buffer uninitialized."
    ),

    # ── 1.E Undefined behavior and dangerous operations ─────────
    ChecklistItem(
        id="DIV-001", section="1.E", category="Safety",
        title="Division or modulo by zero",
        description="Divisor evaluates to constant zero or guaranteed zero expression.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="C99 §6.5.5 / CWE-369",
        example_bad="int res = a / 0;",
        example_good="if (b != 0) { int res = a / b; }",
        explanation="Division by zero triggers a hardware SIGFPE trap, immediately crashing the process."
    ),
    ChecklistItem(
        id="NUM-002", section="1.E", category="Arithmetic",
        title="Invalid shift count (negative or exceeding bit-width)",
        description="Bit shift count is negative or >= 32 (or 64), which is undefined behavior in C.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="C99 §6.5.7",
        example_bad="int x = 1 << 35;",
        example_good="long long x = 1LL << 35;",
        explanation="Shifting by >= width of type is undefined in C and produces unpredictable results."
    ),
    ChecklistItem(
        id="UB-001", section="1.E", category="Undefined Behavior",
        title="Unsequenced modification of scalar object",
        description="Object modified multiple times or modified and read without an intervening sequence point (e.g. i = i++).",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="C99 §6.5 / CERT EXP30-C",
        example_bad="i = i++;",
        example_good="i++;",
        explanation="Between the previous and next sequence point, a scalar object shall have its stored value modified at most once."
    ),

    # ── 1.F Array and string errors ─────────────────────────────
    ChecklistItem(
        id="ARR-001", section="1.F", category="Safety",
        title="Array index out of bounds",
        description="Array subscript is negative or strictly >= declared array length.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="C99 §6.5.2.1 / CWE-129 / CERT ARR30-C",
        example_bad="int arr[3]; arr[5] = 10;",
        example_good="int arr[3]; arr[2] = 10;",
        explanation="Buffer underflow or overflow corrupts adjacent variables or control data."
    ),
    ChecklistItem(
        id="ARR-002", section="1.F", category="Safety",
        title="Off-by-one array bounds error in loop",
        description="Loop condition 'i <= length' accesses index 'length', exceeding bounds of 'arr[length]'.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-193 / CERT ARR30-C",
        example_bad="for (int i = 0; i <= 5; i++) arr[i] = 0; /* arr is size 5 */",
        example_good="for (int i = 0; i < 5; i++) arr[i] = 0;",
        explanation="Valid indices for arr[N] are 0..N-1; accessing arr[N] is off-by-one out-of-bounds."
    ),
    ChecklistItem(
        id="STR-001", section="1.F", category="String Safety",
        title="Unsafe strcpy / strcat without bounds checking",
        description="Using unbounded string copying or concatenation functions.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CERT STR03-C / CWE-120",
        example_bad="strcpy(dest, src);",
        example_good="strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest)-1] = '\\0';",
        explanation="Unbounded copying overflows destination buffer if source exceeds capacity."
    ),
    ChecklistItem(
        id="STR-002", section="1.F", category="String Safety",
        title="Use of gets() — unconditional buffer overflow",
        description="gets() reads unlimited input into buffer without any bounds checking.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="ISO C11 (removed) / CWE-242",
        example_bad="char buf[64]; gets(buf);",
        example_good="char buf[64]; fgets(buf, sizeof(buf), stdin);",
        explanation="gets() is obsolete and guarantees buffer overflow; removed from ISO C11 standard."
    ),
    ChecklistItem(
        id="STR-004", section="1.F", category="String Safety",
        title="Comparing strings with == instead of strcmp",
        description="Using pointer equality '==' to compare string contents.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CERT STR00-C",
        example_bad="if (name == \"admin\") { ... }",
        example_good="if (strcmp(name, \"admin\") == 0) { ... }",
        explanation="Comparing strings with '==' checks memory addresses, not string contents."
    ),
    ChecklistItem(
        id="STR-005", section="1.F", category="String Safety",
        title="Buffer capacity overflow in concatenation",
        description="Concatenating strings into fixed buffer exceeds destination capacity.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-120",
        example_bad="char b[10] = \"hello \"; strcat(b, name); /* name has length 10 */",
        example_good="char b[25] = \"hello \"; strncat(b, name, sizeof(b) - strlen(b) - 1);",
        explanation="Total characters concatenated exceed buffer capacity."
    ),

    # ── 1.G Integer, arithmetic, and numerical errors ───────────
    ChecklistItem(
        id="NUM-001", section="1.G", category="Arithmetic",
        title="Floating-point exact equality comparison",
        description="Comparing floating point values using '==' or '!=' directly.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CERT FLP00-C",
        example_bad="if (f == 0.3) { ... }",
        example_good="if (fabs(f - 0.3) < 1e-9) { ... }",
        explanation="IEEE 754 floating-point arithmetic has rounding errors; exact equality rarely holds."
    ),
    ChecklistItem(
        id="NUM-003", section="1.G", category="Arithmetic",
        title="Signed integer overflow (exceeds INT_MAX)",
        description="Constant arithmetic or loop counter exceeds 32-bit INT_MAX (2147483647).",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.5 / CWE-190 / CERT INT32-C",
        example_bad="int res = 2147483647 + 1;",
        example_good="long long res = 2147483647LL + 1LL;",
        explanation="In C, signed integer overflow is Undefined Behavior and can cause wrap-around bugs."
    ),
    ChecklistItem(
        id="NUM-004", section="1.G", category="Arithmetic",
        title="Signed integer underflow (below INT_MIN)",
        description="Constant arithmetic subtraction drops below 32-bit INT_MIN (-2147483648).",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.5 / CWE-191",
        example_bad="int res = -2147483648 - 1;",
        example_good="long long res = -2147483648LL - 1LL;",
        explanation="Signed integer underflow is undefined behavior in standard C."
    ),
    ChecklistItem(
        id="NUM-005", section="1.G", category="Arithmetic",
        title="Signed vs. unsigned comparison hazard",
        description="Comparing signed with unsigned types (e.g. sizeof) implicitly casts signed to unsigned.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.3.1.8 / CWE-195 / CERT INT02-C",
        example_bad="int i = -1; if (i < sizeof(arr)) { ... }",
        example_good="int i = -1; if (i >= 0 && (size_t)i < sizeof(arr)) { ... }",
        explanation="-1 converts to UINT_MAX / SIZE_MAX, inverting the comparison logic unexpectedly."
    ),
    ChecklistItem(
        id="NUM-006", section="1.G", category="Arithmetic",
        title="Narrowing integer truncation",
        description="Assigning out-of-range integer literal to char ([-128, 127]) or short ([-32768, 32767]).",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-197",
        example_bad="char c = 300;",
        example_good="int c = 300;",
        explanation="Value exceeds target byte capacity and will be truncated lossily."
    ),
    ChecklistItem(
        id="NUM-008", section="1.G", category="Arithmetic",
        title="Unintended integer division assigned to float",
        description="Integer division truncates fraction to zero before assignment to float/double.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.5.5 / CERT FLP06-C",
        example_bad="float ratio = 1 / 2;",
        example_good="float ratio = 1.0f / 2.0f;",
        explanation="In C, 1 / 2 evaluates to integer 0 before assignment to float."
    ),

    # ── 1.H Control-flow and logic bugs ─────────────────────────
    ChecklistItem(
        id="BUG-001", section="1.H", category="Logic",
        title="Assignment inside condition when equality intended",
        description="Single '=' used in condition instead of '=='.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CERT EXP45-C / CWE-480",
        example_bad="if (a = 5) { ... }",
        example_good="if (a == 5) { ... }",
        explanation="Assignment mutates variable and evaluates truth of assignment instead of comparing."
    ),
    ChecklistItem(
        id="BUG-002", section="1.H", category="Logic",
        title="Empty if body due to stray semicolon",
        description="Solitary semicolon immediately follows 'if (cond);', executing block unconditionally.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-670",
        example_bad="if (age > 40); { printf(\"Senior\"); }",
        example_good="if (age > 40) { printf(\"Senior\"); }",
        explanation="Semicolon terminates the if body immediately; the block executes regardless of condition."
    ),
    ChecklistItem(
        id="LOG-002", section="1.H", category="Logic",
        title="Impossible / contradictory condition",
        description="Condition is logically impossible and can never evaluate to true.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-570",
        example_bad="if (age > 100 && age < 0) { ... }",
        example_good="if (age > 100 || age < 0) { ... }",
        explanation="Mutually exclusive boolean expressions result in permanently dead branches."
    ),
    ChecklistItem(
        id="CFA-001", section="1.H", category="Control Flow",
        title="Unreachable code after return or break",
        description="Statements placed after unconditional return or break can never be reached.",
        severity="MAJOR", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-561",
        example_bad="return 0; printf(\"Done\");",
        example_good="return 0;",
        explanation="Dead statements inflate binary size and indicate faulty control flow."
    ),

    # ── 1.I Input validation and error handling ─────────────────
    ChecklistItem(
        id="LOG-004", section="1.I", category="Input Validation",
        title="Ignored function return value",
        description="Return value of functions like scanf(), gets(), or malloc() is discarded.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CERT ERR33-C / CWE-252",
        example_bad="scanf(\"%d\", &x);",
        example_good="if (scanf(\"%d\", &x) != 1) { return -1; }",
        explanation="Ignoring return values prevents detecting input parse failures."
    ),

    # ── 1.J Security vulnerabilities ────────────────────────────
    ChecklistItem(
        id="SEC-001", section="1.J", category="Security",
        title="Format string vulnerability",
        description="Passing non-constant user string directly as format argument to printf/sprintf.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-134 / CERT FIO30-C",
        example_bad="printf(user_input);",
        example_good="printf(\"%s\", user_input);",
        explanation="Attackers inject %n or %p specifiers to read stack secrets or overwrite memory."
    ),
    ChecklistItem(
        id="SEC-003", section="1.J", category="Security",
        title="Command injection through system()",
        description="Invoking shell command with potentially untrusted arguments.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="CWE-78 / CERT ENV33-C",
        example_bad="system(cmd);",
        example_good="execve(\"/bin/ls\", args, env);",
        explanation="Executing shell commands allows remote arbitrary command execution."
    ),
    ChecklistItem(
        id="SEC-011", section="1.J", category="Security",
        title="Hardcoded credentials or API secrets",
        description="Source code contains embedded plaintext passwords or API keys.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="CWE-798",
        example_bad="char *token = \"secret_api_key_12345\";",
        example_good="char *token = getenv(\"API_KEY\");",
        explanation="Hardcoded secrets can be extracted from compiled binaries or repositories."
    ),
    ChecklistItem(
        id="SEC-007", section="1.J", category="Security",
        title="Missing address-of operator '&' in scanf",
        description="Passing non-pointer argument to scanf/sscanf format specifier expecting pointer.",
        severity="CRITICAL", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CERT FIO34-C / CWE-476",
        example_bad="int x; scanf(\"%d\", x);",
        example_good="int x; scanf(\"%d\", &x);",
        explanation="scanf writes received input to memory addresses; passing raw scalar value causes a crash or arbitrary memory write."
    ),

    # ── 1.K Files, resources, and operating-system interactions ─
    ChecklistItem(
        id="RES-001", section="1.K", category="Resource Safety",
        title="Unclosed file handle / file descriptor leak",
        description="File opened via fopen() is not closed with fclose() before function exit.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-775 / CERT FIO42-C",
        example_bad="FILE *f = fopen(\"data.txt\", \"r\"); return 0;",
        example_good="FILE *f = fopen(\"data.txt\", \"r\"); ... fclose(f); return 0;",
        explanation="Leaking file handles leads to system descriptor exhaustion (EMFILE error)."
    ),
    ChecklistItem(
        id="RES-002", section="1.K", category="Resource Safety",
        title="Unchecked fopen() result",
        description="File opened without verifying if the returned FILE* handle is NULL.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CERT FIO42-C / CWE-252",
        example_bad="FILE *f = fopen(\"file.txt\", \"r\"); fgetc(f);",
        example_good="FILE *f = fopen(\"file.txt\", \"r\"); if (!f) return -1; fgetc(f);",
        explanation="If file cannot be opened, fgetc(NULL) crashes immediately."
    ),

    # ── 1.O Code-quality and maintainability issues ─────────────
    ChecklistItem(
        id="DFA-001", section="1.O", category="Maintainability",
        title="Unused variable declaration",
        description="Variable is declared but never referenced or read in scope.",
        severity="MINOR", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-563",
        example_bad="int unused = 100;",
        example_good="/* remove unused variable */",
        explanation="Unused variables clutter code, consume stack space, and confuse maintainers."
    ),
    ChecklistItem(
        id="STY-004", section="1.O", category="Style",
        title="Magic number without named constant",
        description="Unexplained raw numeric literal used in program logic.",
        severity="INFO", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="MISRA C:2012",
        example_bad="if (age > 18) { ... }",
        example_good="#define VOTING_AGE 18\nif (age > VOTING_AGE) { ... }",
        explanation="Magic numbers obscure business logic meaning and hinder maintenance."
    ),

    # ── 2.A Time-complexity optimization ────────────────────────
    ChecklistItem(
        id="CPX-001", section="2.A", category="Optimization",
        title="Naive recursive algorithm with exponential complexity",
        description="Function makes multiple self-recursive calls without memoization (e.g. O(2^n)).",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="Algorithmic Optimization",
        example_bad="int fib(int n) { return fib(n-1) + fib(n-2); }",
        example_good="/* Use iterative dynamic programming or memoized array */",
        explanation="Exponential recursion causes stack overflow and massive execution delays."
    ),
    ChecklistItem(
        id="CPX-003", section="2.A", category="Optimization",
        title="O(n²) nested loop complexity warning",
        description="Nested loop construct creates quadratic time complexity.",
        severity="MEDIUM", confidence="MEDIUM", auto_fix_status="Manual review",
        standard_ref="Algorithmic Optimization",
        example_bad="for(i=0;i<n;i++) for(j=0;j<n;j++) { ... }",
        example_good="/* Consider hash table or linear scan */",
        explanation="Quadratic complexity scales poorly for large inputs."
    ),

    # ── 2.B Redundant computation ───────────────────────────────
    ChecklistItem(
        id="OPT-005", section="2.B", category="Optimization",
        title="Repeated strlen() inside loop condition",
        description="strlen() is called on every iteration of a loop over an unchanged string.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="Performance Best Practice",
        example_bad="for (int i = 0; i < strlen(str); i++)",
        example_good="size_t len = strlen(str);\nfor (int i = 0; i < len; i++)",
        explanation="Calling strlen() inside loop condition turns an O(n) loop into O(n²)."
    ),
    ChecklistItem(
        id="OPT-001", section="2.B", category="Optimization",
        title="Redundant consecutive dead store",
        description="Variable is assigned twice consecutively without being read between writes.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="Compiler DCE Pass",
        example_bad="c = a + b; c = a + b;",
        example_good="c = a + b;",
        explanation="First write is immediately overwritten and has no observable effect."
    ),
    ChecklistItem(
        id="OPT-007", section="2.B", category="Optimization",
        title="Overwritten initial assignment",
        description="Initial value given at declaration is immediately overwritten before read.",
        severity="INFO", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="Compiler Copy Propagation",
        example_bad="int c = 0; c = a + b;",
        example_good="int c = a + b;",
        explanation="Initial assignment to 0 is redundant work."
    ),

    # ── 2.C Loop optimization ───────────────────────────────────
    ChecklistItem(
        id="OPT-008", section="2.C", category="Optimization",
        title="Loop-invariant computation in nested loop",
        description="Inner loop computes value that does not depend on inner loop counter.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="Loop Invariant Code Motion (LICM)",
        example_bad="for(i..) for(j..) { arr[i][j] = i * 10; }",
        example_good="for(i..) { int inv = i * 10; for(j..) { arr[i][j] = inv; } }",
        explanation="Hoisting invariant calculations outside inner loop saves N repetitive operations."
    ),
    ChecklistItem(
        id="OPT-009", section="2.C", category="Optimization",
        title="Loop-invariant constant computation",
        description="Calculation inside loop consists purely of compile-time constants.",
        severity="LOW", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="Loop Invariant Code Motion (LICM)",
        example_bad="for (int i=0; i<n; i++) { sum += 10 * 20; }",
        example_good="int const_val = 10 * 20;\nfor (int i=0; i<n; i++) { sum += const_val; }",
        explanation="Constant arithmetic should be hoisted outside loop body."
    ),

    # ── 2.G Compiler and low-level optimization opportunities ───
    ChecklistItem(
        id="OPT-002", section="2.G", category="Optimization",
        title="Statically known / constant branch (Compile-time foldable)",
        description="Branch condition evaluates to a compile-time constant boolean.",
        severity="LOW", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="Constant Folding / Dead Branch Elimination",
        example_bad="if (10 == 10) { ... }",
        example_good="/* Eliminate branch or keep block directly */",
        explanation="Branch can be statically folded at compile time, eliminating branch prediction penalty."
    ),
    ChecklistItem(
        id="OPT-003", section="2.G", category="Optimization",
        title="Redundant nested condition subsumption",
        description="Inner condition is already guaranteed by outer condition.",
        severity="LOW", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="Boolean Simplification",
        example_bad="if (a != 0) { if (a > 0) { ... } }",
        example_good="if (a > 0) { ... }",
        explanation="a > 0 already guarantees a != 0; nested check is redundant."
    ),
    ChecklistItem(
        id="OPT-006", section="2.E", category="Optimization",
        title="I/O operation inside performance-critical loop",
        description="printf() or disk I/O called inside tight loop iterations.",
        severity="MEDIUM", confidence="MEDIUM", auto_fix_status="Suggested fix",
        standard_ref="I/O Buffering Best Practice",
        example_bad="for(i=0; i<10000; i++) printf(\"%d\\n\", i);",
        example_good="/* Use buffered output or snprintf batching */",
        explanation="System call overhead in console I/O dominates loop execution time."
    ),
    ChecklistItem(
        id="CFA-002", section="1.H", category="Control Flow",
        title="Missing return statement in non-void function",
        description="Function with non-void return type may exit without returning a value.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §6.8.6.4 / CERT MSC37-C",
        example_bad="int calc(int x) { if (x > 0) return x; }",
        example_good="int calc(int x) { if (x > 0) return x; return 0; }",
        explanation="Reaching the end of a non-void function without a return statement is undefined behavior."
    ),
    ChecklistItem(
        id="CFA-003", section="1.H", category="Control Flow",
        title="Unreachable statement after jump or return",
        description="Statements following return, break, or continue will never be executed.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-561",
        example_bad="return val; x = 10; /* Unreachable */",
        example_good="return val;",
        explanation="Dead code increases cognitive complexity and often indicates broken logic."
    ),
    ChecklistItem(
        id="DFA-003", section="1.H", category="Data Flow",
        title="Dead store — value overwritten without being read",
        description="Variable is assigned a value that is overwritten before any subsequent read.",
        severity="LOW", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="CWE-563 / CERT MSC13-C",
        example_bad="int c = 10; c = 20;",
        example_good="int c = 20;",
        explanation="Assigning values that are never read is redundant work and obscures data flow."
    ),
    ChecklistItem(
        id="DFA-004", section="1.O", category="Data Flow",
        title="Variable assigned but never used",
        description="Variable is initialized or assigned but never subsequently referenced.",
        severity="LOW", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-563",
        example_bad="int result = y * 2; return 0;",
        example_good="return 0;",
        explanation="Variables that are never read consume stack space and indicate incomplete logic."
    ),
    ChecklistItem(
        id="LOG-005", section="1.H", category="Logic",
        title="Empty loop body due to accidental semicolon",
        description="Loop has empty body due to stray semicolon on while/for header.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-670",
        example_bad="while (i < 10); { i++; }",
        example_good="while (i < 10) { i++; }",
        explanation="Stray semicolon after loop header creates an accidental empty loop body (often an infinite loop)."
    ),
    ChecklistItem(
        id="MEM-005", section="1.D", category="Memory Safety",
        title="Dereferencing unchecked allocation result",
        description="Pointer returned by malloc/calloc is dereferenced without verifying != NULL.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CWE-476 / CERT MEM32-C",
        example_bad="int *p = malloc(100); *p = 10;",
        example_good="int *p = malloc(100); if (p) { *p = 10; }",
        explanation="If memory allocation fails, dereferencing the returned NULL pointer crashes with SIGSEGV."
    ),
    ChecklistItem(
        id="OPT-004", section="2.A", category="Performance",
        title="Nested loop — quadratic O(n²) time complexity",
        description="Double nested loop over input data estimates O(n²) asymptotic complexity.",
        severity="MEDIUM", confidence="MEDIUM", auto_fix_status="Suggested fix",
        standard_ref="Time Complexity Optimization",
        example_bad="for (i=0; i<n; i++) for (j=0; j<n; j++) { ... }",
        example_good="/* Use hash table or direct indexing where applicable */",
        explanation="Quadratic time complexity scales poorly for large inputs; consider algorithmic improvements."
    ),
    ChecklistItem(
        id="STR-003", section="1.D", category="String Safety",
        title="Overlapping memory regions in memcpy",
        description="Calling memcpy() with source and destination that point to overlapping regions.",
        severity="HIGH", confidence="HIGH", auto_fix_status="Safe auto-fix",
        standard_ref="C99 §7.21.2.2 / CERT MEM07-C",
        example_bad="memcpy(ptr, ptr, size);",
        example_good="memmove(ptr, ptr, size);",
        explanation="In C standard, memcpy with overlapping regions produces undefined behavior; use memmove."
    ),
    ChecklistItem(
        id="STY-001", section="1.O", category="Code Quality",
        title="Identifier naming convention inconsistency",
        description="Identifier uses non-idiomatic naming conventions (e.g. mixed camelCase and snake_case).",
        severity="LOW", confidence="MEDIUM", auto_fix_status="Suggested fix",
        standard_ref="C Style Guidelines",
        example_bad="int myVariable_name;",
        example_good="int my_variable_name;",
        explanation="Consistent identifier naming dramatically improves codebase maintainability."
    ),
    ChecklistItem(
        id="STY-002", section="1.O", category="Code Quality",
        title="Excessive line length exceeding column limit",
        description="Source code line exceeds recommended 100 character width limit.",
        severity="LOW", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="Readability Standards",
        example_bad="int total = calculate_everything_with_extremely_long_names(param1, param2, param3, param4, param5);",
        example_good="int total = calculate_everything(\n    param1, param2, param3);\n",
        explanation="Long lines require horizontal scrolling and reduce visual code scanning speed."
    ),
    ChecklistItem(
        id="STY-003", section="1.O", category="Code Quality",
        title="Excessive function length (> 50 lines)",
        description="Function spans too many lines of code, exceeding modularity guidelines.",
        severity="LOW", confidence="MEDIUM", auto_fix_status="Manual review",
        standard_ref="Modularity Guidelines",
        example_bad="void god_function() { /* 150 lines of mixed responsibilities */ }",
        example_good="void small_focused_function() { /* decomposed tasks */ }",
        explanation="Long functions typically violate Single Responsibility Principle and are hard to test."
    ),
    ChecklistItem(
        id="CPX-002", section="1.O", category="Code Quality",
        title="Excessive condition and loop nesting depth (> 4 levels)",
        description="Code contains deeply nested blocks exceeding recommended cognitive threshold.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="CERT MSC04-C",
        example_bad="if (a) { if (b) { if (c) { if (d) { ... } } } }",
        example_good="if (a && b && c && d) { ... }",
        explanation="Deep nesting exponentially increases cognitive load and testing complexity."
    ),
    ChecklistItem(
        id="MET-001", section="1.O", category="Maintainability",
        title="High Cyclomatic Complexity (> 10)",
        description="Function has too many linearly independent control flow paths (McCabe metric).",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="McCabe Complexity (1976)",
        example_bad="/* Function with 15 branches and switches */",
        example_good="/* Decomposed helper functions */",
        explanation="Functions with cyclomatic complexity > 10 require more unit tests and have higher defect rates."
    ),
    ChecklistItem(
        id="MET-002", section="1.O", category="Maintainability",
        title="High Cognitive Complexity",
        description="Function contains multiple nested control breaks, making mental evaluation difficult.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Manual review",
        standard_ref="SonarSource Cognitive Complexity",
        example_bad="/* Nested loops with breaks, continues, and conditions */",
        example_good="/* Guard clauses and early returns */",
        explanation="Cognitive complexity measures the mental effort required to understand code execution flow."
    ),
    ChecklistItem(
        id="MET-003", section="1.O", category="Maintainability",
        title="Low Maintainability Index (< 65)",
        description="Composite Halstead Volume and Cyclomatic metric indicates high technical debt.",
        severity="MEDIUM", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="SEI Maintainability Index",
        example_bad="/* Complex, monolithic code with poor vocabulary density */",
        example_good="/* Refactored, well-documented modular code */",
        explanation="Code with Maintainability Index below 65 is classified as difficult to maintain."
    ),
    ChecklistItem(
        id="MET-004", section="1.O", category="Maintainability",
        title="Deep Scope Nesting Metric Warning",
        description="Maximum nesting depth of control flow blocks in function exceeds 4 levels.",
        severity="LOW", confidence="HIGH", auto_fix_status="Suggested fix",
        standard_ref="Clean Code Guidelines",
        example_bad="/* 5+ nested indentation levels */",
        example_good="/* Guard clause flattening */",
        explanation="Flattening nested conditions with early returns dramatically simplifies code reasoning."
    ),
    ChecklistItem(
        id="MET-005", section="1.O", category="Maintainability",
        title="High Technical Debt Ratio",
        description="Estimated remediation time exceeds acceptable threshold for module size.",
        severity="LOW", confidence="MEDIUM", auto_fix_status="Suggested fix",
        standard_ref="SQALE Methodology",
        example_bad="/* High density of code smells and defects */",
        example_good="/* Clean, remediated code with zero unresolved smells */",
        explanation="Technical debt quantifies the future cost of rework caused by choosing quick over clean solutions."
    )
]


# ================================================================ #
#  Checklist Query & Inspection Functions
# ================================================================ #

def get_checklist_items() -> List[Dict[str, Any]]:
    """Return all catalog items formatted as dicts."""
    return [
        {
            "id": item.id,
            "section": item.section,
            "category": item.category,
            "title": item.title,
            "description": item.description,
            "severity": item.severity,
            "confidence": item.confidence,
            "auto_fix_status": item.auto_fix_status,
            "standard_ref": item.standard_ref,
            "example_bad": item.example_bad,
            "example_good": item.example_good,
            "explanation": item.explanation,
        }
        for item in CHECKLIST_ITEMS
    ]


def get_checklist_summary() -> Dict[str, Any]:
    """Return category counts and breakdown for the catalog."""
    sections: Dict[str, int] = {}
    severities: Dict[str, int] = {}
    fix_statuses: Dict[str, int] = {}

    for item in CHECKLIST_ITEMS:
        sections[item.section] = sections.get(item.section, 0) + 1
        severities[item.severity] = severities.get(item.severity, 0) + 1
        fix_statuses[item.auto_fix_status] = fix_statuses.get(item.auto_fix_status, 0) + 1

    return {
        "total_rules": len(CHECKLIST_ITEMS),
        "sections": sections,
        "severities": severities,
        "fix_statuses": fix_statuses
    }


def find_item_by_code(code: str) -> Optional[ChecklistItem]:
    """Find checklist item by rule ID."""
    for item in CHECKLIST_ITEMS:
        if item.id == code:
            return item
    return None


# ================================================================ #
#  Suppression Handling (// NOLINT, // @suppress(RULE_ID))
# ================================================================ #

SUPPRESSION_REGEX = re.compile(
    r'(?:NOLINT|@suppress|suppress)[\s\(:*]*([A-Za-z0-9\-_,\s]*)',
    re.IGNORECASE
)

def is_issue_suppressed(line_str: str, prev_line_str: str, rule_code: str) -> bool:
    """
    Check if a rule is suppressed via inline comments:
      // NOLINT
      // NOLINT(MEM-001)
      // @suppress(MEM-001)
      /* NOLINT: NUM-003 */
    Checks both the finding line and the preceding line.
    """
    for text in (line_str, prev_line_str):
        if not text:
            continue
        if "nolint" in text.lower() or "suppress" in text.lower():
            # Check for unconditional NOLINT
            if re.search(r'\bNOLINT\b(?!\()', text, re.IGNORECASE) or re.search(r'@suppress\b(?!\()', text, re.IGNORECASE):
                return True
            # Check for targeted NOLINT(CODE)
            m = SUPPRESSION_REGEX.search(text)
            if m:
                target_codes = [c.strip().upper() for c in m.group(1).replace(')', '').replace(':', '').split(',')]
                if not target_codes or target_codes == [''] or rule_code.upper() in target_codes:
                    return True
    return False


def apply_suppressions(issues: List[Any], source_lines: List[str]) -> Tuple[List[Any], List[Any]]:
    """
    Separates issues into active issues and suppressed issues based on inline comments.
    Returns: (active_issues, suppressed_issues)
    """
    active = []
    suppressed = []

    for issue in issues:
        idx = getattr(issue, 'line', 1) - 1
        curr_line = source_lines[idx] if 0 <= idx < len(source_lines) else ""
        prev_line = source_lines[idx - 1] if 0 <= idx - 1 < len(source_lines) else ""
        code = getattr(issue, 'code', '')

        if is_issue_suppressed(curr_line, prev_line, code):
            setattr(issue, 'suppressed', True)
            suppressed.append(issue)
        else:
            setattr(issue, 'suppressed', False)
            active.append(issue)

    return active, suppressed
