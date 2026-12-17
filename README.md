# Static Code Quality Analyzer & Automated Repair Engine

An end-to-end **Static Code Quality Analyzer, Compiler Pipeline Evaluator, Hybrid Runtime Instrumentation Engine, and Automated Repair Tool** for **C** and **Python**, built from scratch using compiler theory principles in pure Python with zero external `pip` dependencies.

---

## What It Does

Unlike regex-based linters, this tool implements a multi-phase compiler pipeline—from lexical scanning and recursive-descent parsing to AST construction, type checking, Control Flow Graph (CFG) generation, Three-Address Code (TAC) IR optimization, data-flow/control-flow analysis, semantic clone detection, automated AST-based code repair, and dynamic canary instrumentation—exposed via both a **CLI** and an interactive **Web Dashboard**.

### Key Capabilities

- **Full C Compiler Front-End & IR Pipeline**:
  - **Lexer & Tokens (`tokens.py`, `lexer.py`)**: Finite-state tokenization with line/column tracking.
  - **Recursive Descent Parser & Typed AST (`parser.py`, `ast_nodes.py`)**: LL(k) parsing into an AST with Visitor support.
  - **Symbol Table & Type Checker (`symbol_table.py`, `type_checker.py`)**: Lexical scope resolution and semantic type validation.
  - **Control Flow Graph (`cfg.py`)**: Basic-block partitioning, conditional edges, and loop back-edges.
  - **IR, Optimization & Target Codegen (`ir_generator.py`)**: Three-Address Code (TAC) generation, constant folding, dead-code elimination, copy propagation, and x86_64/assembly target simulation.
- **Cognitive & Structural Complexity Metrics (`analysis.py`)**:
  - Implements **Cognitive Complexity** (SonarSource 2017 nesting penalties and linear boolean-chain rules) alongside **McCabe Cyclomatic Complexity** and **Halstead** metrics.
- **Automated Repair & Code Synthesis (`autofix.py`)**:
  - Rewrites the AST in-memory to fix issues (e.g., uninitialized variables, unreachable dead code, missing return statements, naming conventions) and unparses clean source code with unified diffs (`--diff`) or in-place output (`--fix`).
- **Semantic Code Clone Detection (`clones.py`)**:
  - Canonicalizes AST subtrees (`$ID0`, `$ID1`, ...) and hashes structures to detect exact (**Type-1**), parameterized (**Type-2**), and Jaccard near-miss (**Type-3**) clones.
- **Inter-Procedural Call Graph & Rule Checklist (`callgraph.py`, `checklist.py`, `audit_rules.py`)**:
  - Builds function call graphs and evaluates categorized error-detection and security/maintainability rules.
- **Python Multi-Language Support (`python_analyzer.py`)**:
  - Uses Python's standard `ast` module to analyze Python files for cognitive/cyclomatic complexity, unreachable code, mutable default arguments, bare `except`, unused variables, dangerous built-ins (`eval`/`exec`), clones, CFG, and deterministic auto-fixes.
- **Hybrid Dynamic Instrumentation (`hybrid_engine.py`)**:
  - Injects runtime safety canaries into C code (`malloc`/`calloc` ceiling guards, array bounds checks, post-free nullification / use-after-free traps, and input sanitization) and provides a dynamic memory & canary simulator.
- **Encrypted Audit Vault (`audit_logger.py`, `vault_manager.py`, `Open_Audit_Vault.bat`)**:
  - Stores diagnostics and remediation diffs in an encrypted SQLite container (`audit_vault.db`) using 256-bit keystream encryption + HMAC-SHA256 verification, with GUI/CLI export to Markdown or JSON.
- **Interactive Web Dashboard & Multi-Format Reporting (`server.py`, `web/`, `reporter.py`)**:
  - Serves a local web UI (`web/index.html`, `web/app.js`, `web/style.css`) and exports ANSI console, HTML, and JSON reports.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Core Engine** | Python 3.9+ standard library only (zero external `pip` packages) |
| **Python Analysis** | Python built-in `ast` module |
| **Web Server & API** | Python `http.server` (`server.py`) |
| **Web Frontend** | Vanilla HTML5, CSS3, and JavaScript (`web/index.html`, `web/style.css`, `web/app.js`) |
| **Audit Vault** | `sqlite3` + PBKDF2 / HMAC-SHA256 authenticated encryption (`audit_logger.py`, `vault_manager.py`) |

---

## Compiler Architecture & Pipeline

```mermaid
graph TD
    A[C / Python Source Code] --> B[Lexer & Parser / Python AST]
    B --> C[Symbol Table & Type Checker]
    C --> D[CFG Builder]
    D --> E[IR Generator & Optimizer]
    D --> F[Analysis Engine: DFA, CFA, Cognitive Complexity, Clones, Call Graph]
    F --> G[Auto-Fix AST Rewriter / Hybrid Canary Injector]
    F --> H[Reporter: Console / HTML / JSON / Web Dashboard]
```

---

## Project Structure

```text
static-code-analyzer/
├── main.py                        # CLI entry point for C analysis, graphs, and auto-fix
├── server.py                      # HTTP server + JSON API for the web dashboard
├── web/                           # Web UI (index.html, app.js, style.css)
├── tokens.py / lexer.py           # Lexical analyzer & token definitions
├── ast_nodes.py / parser.py       # Typed AST hierarchy & LL(k) recursive descent parser
├── symbol_table.py / type_checker.py  # Scope resolution & semantic type checking
├── cfg.py                         # Control Flow Graph builder
├── ir_generator.py                # TAC IR generation, optimization, and target codegen
├── analysis.py                    # DFA, CFA, Cognitive Complexity, Halstead, Style rules
├── autofix.py                     # AST rewriting & source synthesis engine
├── clones.py                      # AST canonicalization & Type-1/2/3 clone detector
├── callgraph.py                   # Inter-procedural call graph builder
├── python_analyzer.py             # Python AST-based static analyzer, CFG, & auto-fix
├── hybrid_engine.py               # Runtime C canary injection & memory/canary simulator
├── checklist.py / audit_rules.py  # Categorized rule taxonomy and audit policy
├── reporter.py                    # ANSI console, HTML, and JSON reporters
├── audit_logger.py / vault_manager.py  # Encrypted SQLite audit vault & exporter
├── samples/                       # Sample C & Python programs for testing/demos
└── test_*.py                      # Automated unit & integration test suites
```

---

## Getting Started

### Prerequisites

- **Python 3.9+** (no `pip install` required)

### Launch the Web Dashboard

```bash
python server.py
```

Then open the dashboard URL printed in the terminal in your browser.

**Server API Endpoints:**
- `GET /api/samples` — Load built-in sample programs
- `GET /api/checklist` — Retrieve categorized rule checklist
- `GET /api/history` — View recent analysis runs
- `POST /api/analyze` — Run full multi-pass static analysis
- `POST /api/fix` — Generate unified diff and repaired source
- `POST /api/hybrid/instrument` — Inject C dynamic safety canaries
- `POST /api/hybrid/simulate` — Run the dynamic memory & canary simulator
- `POST /api/export/json` — Export analysis output as JSON

### CLI Usage (`main.py`)

```bash
# Run full analysis with console report
python main.py samples/buggy_sample.c

# Preview unified auto-fix diff
python main.py samples/buggy_sample.c --diff

# Apply automated fixes to a .fixed.c file
python main.py samples/buggy_sample.c --fix

# Export HTML or JSON reports
python main.py samples/buggy_sample.c --html report.html
python main.py samples/buggy_sample.c --json report.json

# Inspect CFG, Call Graph, or AST
python main.py samples/clean_sample.c --cfg
python main.py samples/clean_sample.c --callgraph
python main.py samples/clean_sample.c --ast
```

### Run Tests

```bash
python test_analyzer.py
```
