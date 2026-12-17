# 🔍 Static Code Quality Analyzer (Compiler Capstone Project)

An end-to-end **Static Code Quality Analyzer and Automated Repair Engine** for C source code, built entirely from scratch using compiler theory principles.

Unlike superficial regex-based linters, this tool implements the full compiler front-end pipeline—**Lexer**, **Recursive Descent Parser**, **Abstract Syntax Tree (AST)**, **Lexical Scoping & Symbol Table**, **Type Checker**, and **Control Flow Graph (CFG)**—coupled with data-flow analysis, code synthesis, and multi-format reporting.

---

## 🌟 Key Project Novelties

This project features **3 distinct, research-backed novelties** that exceed standard compiler coursework expectations:

### ★ Novelty 1: Cognitive Complexity Analysis (SonarSource 2017 Model)
Standard linters stop at **McCabe's Cyclomatic Complexity** ($M = E - N + 2P$), which solely counts decision points in the graph without considering human readability. 
This analyzer implements **Cognitive Complexity**:
* **Nesting Penalties**: Deeply nested control structures incur compounding difficulty penalties ($+1$ for outer `if`, $+2$ for nested `if`, $+3$ for inner loop).
* **Linear Boolean Chains**: Consecutive logical operators of the same type (`a && b && c`) count as $+1$, rather than bloating the score like Cyclomatic Complexity.
* **Structural Break Penalties**: Switch statements and guard clauses are treated naturally without penalizing clean architecture.

```c
// Cyclomatic = 4, Cognitive = 7 (High mental burden due to nesting)
if (a > 0) {                     // +1
    if (b > 10) {                // +2 (nesting penalty)
        while (c > 0) {          // +3 (compounded nesting penalty)
            score += c--;
        }
    }
}

// Cyclomatic = 3, Cognitive = 1 (Low mental burden, linear flow)
if (a > 0 && b > 0 && c > 0) {   // +1 (no nesting, single mental decision)
    return 1;
}
```

---

### ★ Novelty 2: Auto-Fix Engine & Code Synthesis (AST Rewriter + Unparser)
Bridges **Compiler Analysis** and **Compiler Synthesis**:
1. Inspects detected static issues (`DFA-001`, `DFA-002`, `CFA-001`, `CFA-003`).
2. Mutates and transforms the AST in-memory (AST Rewriting).
3. **Unparses** the modified AST back into clean, properly-indented C source code.
4. Generates standard **Unified Diffs** with terminal colorization (`--diff`) or applies repairs directly (`--fix`).

**Supported Automated Repairs:**
* **Uninitialized Variables**: Auto-inserts safe type-specific default initializers (`int` $\to 0$, pointer $\to \text{NULL}$, `float` $\to 0.0$).
* **Dead Code Pruning**: Strips unreachable statements trailing `return`, `break`, or `continue`.
* **Missing Returns**: Injects default return statements into non-void functions.
* **Identifier Refactoring**: Auto-converts non-standard `camelCase` identifiers to idiomatic `snake_case` across declarations and references.

---

### ★ Novelty 3: Semantic Code Clone Detection (Type-1 & Type-2 Clones)
Detects algorithmic duplication even when variable names and literals differ:
* **AST Subtree Canonicalization**: Linearizes AST nodes and replaces identifiers with sequential placeholder tokens (`$ID0`, `$ID1`, etc.).
* **Structural Hashing**: Computes SHA-256 hashes of canonicalized ASTs to pinpoint exact clones (**Type-1**) and parameterized clones (**Type-2**).
* **Jaccard Subtree Similarity**: Computes similarity scores for near-miss clones (**Type-3**).

---

## 🏗️ Compiler Architecture & Pipeline

```mermaid
graph TD
    A[C Source Code] --> B[Lexer / Scanner]
    B -->|Token Stream| C[Recursive Descent Parser]
    C -->|AST Nodes| D[Symbol Table & Type Checker]
    D -->|Decorated AST| E[CFG Builder]
    E -->|Basic Blocks & Edges| F[Analysis Engine]

    subgraph Analysis Engine
        F --> G[Control Flow Analyzer]
        F --> H[Data Flow Analyzer]
        F --> I[Cognitive & Halstead Metrics]
        F --> J[Semantic Clone Detector]
        F --> K[Call Graph Builder]
    end

    Analysis Engine --> L[Auto-Fix Engine / AST Unparser]
    Analysis Engine --> M[Reporting Engine]

    subgraph Outputs
        L --> N[Unified Diff / Fixed Source]
        M --> O[ANSI Console Dashboard]
        M --> P[Interactive HTML Report]
        M --> Q[JSON CI/CD Export]
    end
```

---

## 📁 Project Structure

```
static-code-analyzer/
├── tokens.py           # Token types and Token dataclass
├── lexer.py            # Lexical analyzer / scanner with source tracking
├── ast_nodes.py        # Typed AST hierarchy & Visitor pattern base
├── parser.py           # LL(k) Recursive Descent Parser
├── symbol_table.py     # Hierarchical lexical scoping & Symbol records
├── type_checker.py     # Semantic type verification & reference resolution
├── cfg.py              # Control Flow Graph & Basic Block construction
├── analysis.py         # Control flow, Data flow, Cognitive metrics & Style
├── autofix.py          # ★ Novelty 2: AST rewriting, unparser & diff generator
├── clones.py           # ★ Novelty 3: Semantic Type-1 & Type-2 clone detector
├── callgraph.py        # Call graph, cycle detection & dead function analysis
├── reporter.py         # ANSI Console, HTML dashboard, and JSON reports
├── main.py             # Unified CLI driver
├── test_analyzer.py    # Automated test suite (11 unit tests)
└── samples/
    ├── clean_sample.c       # Clean reference C code (Score: 96/100)
    ├── buggy_sample.c       # Trigger code for DFA/CFA issues & auto-fix
    ├── complexity_demo.c   # Comparison of Cyclomatic vs Cognitive complexity
    └── clone_demo.c        # Demonstrates Type-1 and Type-2 code clones
```

---

## 🚀 Getting Started

### Prerequisites
* Python 3.9+ (No external pip dependencies required; uses Python standard library for maximum portability and zero-friction grading).

### Run the Automated Test Suite
```bash
python test_analyzer.py
```
*Output: 11 tests run and pass in ~0.02s.*

---

## 💻 CLI Usage Guide

### 1. Basic Analysis (Console Report)
```bash
python main.py samples/buggy_sample.c
```

### 2. View Unified Auto-Fix Diff (Novelty 2)
```bash
python main.py samples/buggy_sample.c --diff
```

### 3. Automatically Apply Fixes
```bash
python main.py samples/buggy_sample.c --fix
```
*Creates `samples/buggy_sample.c.fixed.c` with all repair patches applied.*

### 4. Export Interactive HTML Report
```bash
python main.py samples/buggy_sample.c --html report.html
```

### 5. Export Machine-Readable JSON for CI/CD
```bash
python main.py samples/buggy_sample.c --json report.json
```

### 6. Inspect Control Flow Graphs (CFG)
```bash
python main.py samples/clean_sample.c --cfg
```

### 7. Inspect Inter-Procedural Call Graph
```bash
python main.py samples/clean_sample.c --callgraph
```

### 8. Dump Abstract Syntax Tree (AST)
```bash
python main.py samples/clean_sample.c --ast
```

---

## 📊 Compiler Theory Concepts Implemented

| Compiler Phase | Implementation Details in This Project | Relevant Module |
|---|---|---|
| **Lexical Analysis** | Finite-state scanner, comments preservation, source line/col tracking | `lexer.py`, `tokens.py` |
| **Syntax Analysis** | Recursive descent predictive parsing, formal C subset grammar | `parser.py`, `ast_nodes.py` |
| **Semantic Analysis** | Lexical scope chains, type inference, symbol table lookup | `type_checker.py`, `symbol_table.py` |
| **Intermediate Flow** | Basic block partitioning, edge wiring, loop back-edges | `cfg.py` |
| **Data Flow Analysis** | Reaching definitions, uninitialized variables, unused definitions | `analysis.py` |
| **Control Flow Analysis** | Unreachable block reachability, post-return dead code detection | `analysis.py` |
| **Code Synthesis** | AST unparsing, program transformation, patch generation | `autofix.py` |
| **Program Analytics** | Cognitive Complexity, Halstead volume, AST subtree hashing | `analysis.py`, `clones.py` |
