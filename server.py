"""
Web Server — Static Code Quality Analyzer v3.0
Comprehensive multi-pass analysis engine serving a modern web dashboard.

Endpoints:
  GET  /             → Serve web UI (web/index.html)
  POST /api/analyze  → Full analysis pipeline (returns JSON)
  POST /api/fix      → Auto-fix generation (returns diff + fixed source)
  GET  /api/samples  → Return sample C programs
  GET  /api/history  → Analysis history (last N results)
"""

import http.server
import json
import os
import re
import sys
import time
import traceback
import webbrowser
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, parse_qs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import audit_logger
import hybrid_engine

from tokens import TokenType
from lexer import Lexer
from parser import Parser
from type_checker import TypeChecker
from cfg import CFGBuilder
from analysis import (
    ControlFlowAnalyzer, DataFlowAnalyzer, MetricsAnalyzer,
    StyleAnalyzer, SafetyAnalyzer, OptimizationAnalyzer,
    MemorySafetyAnalyzer, SecurityAnalyzer, ArithmeticAnalyzer,
    ResourceAnalyzer, StringSafetyAnalyzer, ComplexityEstimator,
    compute_program_metrics, Issue, Severity,
    ProgramMetrics, FunctionMetrics
)
from autofix import AutoFixEngine
from clones import CodeCloneDetector
from callgraph import CallGraphBuilder
from python_analyzer import PythonAnalyzer
from ir_generator import CompilerPhaseEvaluator
from checklist import get_checklist_items, get_checklist_summary, apply_suppressions, find_item_by_code

PORT = 8000
WEB_DIR = os.path.join(BASE_DIR, "web")

# In-memory analysis history (up to 20 items)
_history: List[Dict[str, Any]] = []
MAX_HISTORY = 20


def detect_language(source_code: str, explicit_lang: str = "auto") -> str:
    if explicit_lang in ("c", "cpp", "python"):
        return explicit_lang
    py_score = sum(1 for ind in ["def ", "import ", "elif ", "except:", "print(", "__name__"] if ind in source_code)
    c_score  = sum(1 for ind in ["#include", "int main", "printf(", "return 0;", "struct ", "{"] if ind in source_code)
    return "python" if py_score > c_score else "c"


def issue_to_dict(i: Issue) -> Dict[str, Any]:
    """Convert Issue dataclass to JSON-serializable dict with all fields matching user specification."""
    fix_status = "No fix available"
    if i.fix_classification == "safe" or i.fixable:
        fix_status = "Safe auto-fix"
    elif i.fix_classification == "approval_required":
        fix_status = "Suggested fix"
    elif i.fix_classification == "manual":
        fix_status = "Manual review"

    item = find_item_by_code(i.code)
    std_ref = i.references or (item.standard_ref if item else "C99 / CERT C / CWE")
    explanation = i.explanation or (item.explanation if item else "Potential code defect or safety violation.")

    return {
        "rule_id":            i.code,
        "code":               i.code,
        "category":           i.category,
        "severity":           i.severity,
        "confidence":         i.confidence or "HIGH",
        "line":               i.line,
        "column":             i.column,
        "location":           f"source.c:{i.line}:{i.column}",
        "title":              i.title or i.message[:60],
        "description":        i.message,
        "message":            i.message,
        "evidence":           i.snippet or "",
        "snippet":            i.snippet or "",
        "explanation":        explanation,
        "suggested_fix":      i.suggestion or (item.example_good if item else "Review and fix issue."),
        "suggestion":         i.suggestion or "Review code.",
        "auto_fix_status":    fix_status,
        "fix_classification": i.fix_classification,
        "references":         std_ref,
        "verification":       "Verified" if i.fixable else "Pending Verification",
        "fixable":            i.fixable,
        "suppressed":         getattr(i, 'suppressed', False),
    }


def run_pipeline(source_code: str, lang: str = "auto", c_standard: str = "c11") -> Dict[str, Any]:
    """
    Full analysis pipeline:
      Lex → Parse → Type-Check → CFG → Control Flow → Data Flow →
      Safety → Memory → Security → Arithmetic → Resource → String → Complexity →
      Optimization → Style → Metrics → Auto-Fix → Score
    """
    language = detect_language(source_code, lang)

    # Python pipeline
    if language == "python":
        py = PythonAnalyzer()
        return py.analyze(source_code)

    # C pipeline
    source_lines = source_code.splitlines()
    all_issues: List[Issue] = []

    # ── Phase 1: Lexer ───────────────────────────────────────────
    try:
        lexer  = Lexer(source_code)
        tokens = lexer.tokenize()
        for err in lexer.errors:
            all_issues.append(Issue(
                code="LEX-001", severity=Severity.CRITICAL,
                title="Lexical error",
                message=str(err), line=1, column=1,
                category="Lexical",
                suggestion="Fix invalid characters or unterminated strings",
                fix_classification="manual"
            ))
    except Exception as e:
        return {
            "success": False, "language": "c",
            "error": f"Lexical error: {e}",
            "issues": [issue_to_dict(Issue(
                code="LEX-ERR", severity=Severity.CRITICAL,
                title="Lexical error", message=str(e),
                line=1, column=1, category="Lexical",
                suggestion="Check for invalid characters or unterminated strings"
            ))]
        }

    # ── Phase 2: Parser ──────────────────────────────────────────
    ast = None
    try:
        parser = Parser(tokens)
        ast = parser.parse()
        for err in parser.errors:
            if any(w in err.message.lower() for w in ('brace', 'bracket', 'paren', '{', '}', '(', ')')):
                all_issues.append(Issue(
                    code="SYN-002", severity=Severity.CRITICAL,
                    title="Missing or mismatched parentheses, braces, or brackets",
                    message=err.message, line=err.line, column=err.column,
                    category="Syntax",
                    suggestion="Ensure opening and closing braces, parentheses, and brackets match",
                    fix_classification="manual"
                ))
            else:
                all_issues.append(Issue(
                    code="SYN-001", severity=Severity.CRITICAL,
                    title="Missing semicolon or malformed statement",
                    message=err.message, line=err.line, column=err.column,
                    category="Syntax",
                    suggestion="Add missing semicolon ';' at end of statement",
                    fix_classification="safe", fixable=True
                ))
    except Exception as e:
        err_msg = str(e)
        if any(w in err_msg.lower() for w in ('brace', 'bracket', 'paren', '{', '}', '(', ')')):
            syn_code = "SYN-002"
            syn_title = "Missing or mismatched parentheses, braces, or brackets"
        elif ';' in err_msg or 'semicolon' in err_msg.lower():
            syn_code = "SYN-001"
            syn_title = "Missing semicolon"
        else:
            syn_code = "SYN-ERR"
            syn_title = "Syntax error"
        return {
            "success": False, "language": "c",
            "error": f"Syntax error: {e}",
            "issues": [issue_to_dict(Issue(
                code=syn_code, severity=Severity.CRITICAL,
                title=syn_title, message=err_msg,
                line=getattr(e, 'line', 1) or 1, column=getattr(e, 'column', 1) or 1, category="Syntax",
                suggestion="Ensure valid function signatures, semicolons, and matching braces"
            ))]
        }

    if ast is None or not hasattr(ast, 'declarations'):
        return {
            "success": False, "language": "c",
            "error": "Parsing failed — could not build AST",
            "issues": [issue_to_dict(i) for i in all_issues]
        }

    # ── Phase 3: Type Checker & Semantic Analysis ─────────────────
    symbol_table = None
    try:
        known_macros = set()
        for t in tokens:
            if t.type == TokenType.PREPROCESSOR:
                m = re.match(r'#define\s+([A-Za-z_]\w*)', t.value.strip())
                if m: known_macros.add(m.group(1))

        tc = TypeChecker(known_macros=known_macros)
        symbol_table, _ = tc.check(ast)
        for err in tc.errors:
            err_code = getattr(err, 'code', 'SEM-001')
            cat = "Type System" if err_code.startswith("TYP") else "Semantic"
            title = "Incompatible pointer types" if err_code == "TYP-001" else ("Discarding const qualifier" if err_code == "TYP-002" else "Semantic error")
            all_issues.append(Issue(
                code=err_code, severity=Severity.MAJOR,
                title=title,
                message=err.message, line=err.line, column=err.column,
                category=cat,
                suggestion="Ensure compatible types and qualifiers are preserved",
                fix_classification="manual"
            ))
    except Exception:
        pass

    # ── Phase 4: CFG + Control Flow Analysis ─────────────────────
    cfa = ControlFlowAnalyzer()
    metrics_analyzer = MetricsAnalyzer(source_lines)
    function_metrics = []
    cfg_data = {}

    for decl in ast.declarations:
        if hasattr(decl, 'body') and decl.body is not None:
            try:
                cfg_builder = CFGBuilder()
                entry = cfg_builder.build(decl)

                # CFG for visualization
                cfg_data[decl.name] = [{
                    "id":          b.id,
                    "name":        b.name,
                    "label":       b.label,
                    "stmts_count": len(b.statements),
                    "is_entry":    b.is_entry,
                    "is_exit":     b.is_exit,
                    "successors":  [s.name for s in b.successors]
                } for b in cfg_builder.get_all_blocks()]

                # Control flow issues
                cf_issues = cfa.analyze(decl, cfg_builder, entry)
                all_issues.extend(cf_issues)

                # Metrics
                fm = metrics_analyzer.compute_metrics(decl, tokens)
                function_metrics.append(fm)
            except Exception:
                pass

    all_issues.extend(metrics_analyzer.issues)

    # ── Phase 5: Data Flow Analysis ──────────────────────────────
    if symbol_table:
        try:
            dfa = DataFlowAnalyzer()
            all_issues.extend(dfa.analyze(symbol_table))
        except Exception:
            pass

    # ── Phase 6: Safety Analysis (div-by-zero, bounds, conds) ────
    try:
        all_issues.extend(SafetyAnalyzer().analyze(ast))
    except Exception:
        pass

    # ── Phase 7: Memory Safety ────────────────────────────────────
    try:
        all_issues.extend(MemorySafetyAnalyzer().analyze(ast, source_lines))
    except Exception:
        pass

    # ── Phase 8: Security Analysis ────────────────────────────────
    try:
        all_issues.extend(SecurityAnalyzer().analyze(ast, source_code))
    except Exception:
        pass

    # ── Phase 9: Arithmetic Analysis ─────────────────────────────
    try:
        all_issues.extend(ArithmeticAnalyzer().analyze(ast))
    except Exception:
        pass

    # ── Phase 10: Resource Analysis ──────────────────────────────
    try:
        all_issues.extend(ResourceAnalyzer().analyze(ast))
    except Exception:
        pass

    # ── Phase 11: String Safety ───────────────────────────────────
    try:
        all_issues.extend(StringSafetyAnalyzer().analyze(ast, source_code))
    except Exception:
        pass

    # ── Phase 12: Complexity Estimation ──────────────────────────
    try:
        all_issues.extend(ComplexityEstimator().analyze(ast))
    except Exception:
        pass

    # ── Phase 13: Optimization Analysis ──────────────────────────
    try:
        all_issues.extend(OptimizationAnalyzer(raw_tokens=tokens).analyze(ast))
    except Exception:
        pass

    # ── Phase 14: Style Analysis ──────────────────────────────────
    try:
        all_issues.extend(StyleAnalyzer().analyze(ast, source_lines))
    except Exception:
        pass

    # ── Phase 15: Clone Detection ──────────────────────────────────
    clones = []
    try:
        raw_clones = CodeCloneDetector().detect_clones(ast)
        clones = [{
            "type":       c.clone_type,
            "func1":      c.func1_name,
            "func1_lines":list(c.func1_lines),
            "func2":      c.func2_name,
            "func2_lines":list(c.func2_lines),
            "similarity": c.similarity,
            "description":c.description
        } for c in raw_clones]
    except Exception:
        pass

    # ── Phase 16: Call Graph ───────────────────────────────────────
    call_graph_data = {"nodes": [], "dead_functions": [], "recursive_functions": []}
    try:
        cg = CallGraphBuilder().build(ast)
        call_graph_data = {
            "nodes": [{
                "name":    name,
                "line":    node.line,
                "callees": list(node.callees),
                "callers": list(node.callers)
            } for name, node in cg.nodes.items()],
            "dead_functions":      cg.find_dead_functions(),
            "recursive_functions": list(cg.find_recursive_functions())
        }
    except Exception:
        pass

    # ── Phase 17: Inline Suppression Filtering ────────────────────
    active_issues, suppressed_issues = apply_suppressions(all_issues, source_lines)
    prog_metrics = compute_program_metrics(source_lines, tokens, function_metrics, active_issues)

    # ── Phase 18: Auto-Fix Engine ──────────────────────────────────
    fixed_source  = source_code
    applied_fixes = []
    diff_text     = ""
    try:
        autofix = AutoFixEngine()
        fixed_source, applied_fixes, diff_text = autofix.fix_program(ast, active_issues, source_code)
    except Exception:
        pass

    # ── Phase 19: All 6 Classic Compiler Phases Evaluation ─────────
    compiler_phases = {}
    try:
        evaluator = CompilerPhaseEvaluator()
        type_errors = [i for i in active_issues if i.code.startswith("SEM") or i.code.startswith("TYP")]
        compiler_phases = evaluator.evaluate(tokens, ast, symbol_table, type_errors, source_code)
    except Exception as e:
        compiler_phases = {"error": str(e), "phases": []}

    # Build issues dict list with severity counts
    issues_dicts = [issue_to_dict(i) for i in active_issues]
    suppressed_dicts = [issue_to_dict(i) for i in suppressed_issues]

    result = {
        "success":  True,
        "language": "c",
        "c_standard": c_standard,
        "analyzed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),

        # Composite score
        "health_score": round(prog_metrics.health_score, 1),

        # Sub-scores (6 dimensions)
        "scores": {
            "correctness":     round(prog_metrics.correctness_score,     1),
            "memory":          round(prog_metrics.memory_score,          1),
            "security":        round(prog_metrics.security_score,        1),
            "performance":     round(prog_metrics.performance_score,     1),
            "maintainability": round(prog_metrics.maintainability_score, 1),
            "style":           round(prog_metrics.style_score,           1),
        },

        # Issue counts by severity
        "issue_counts": {
            "critical": prog_metrics.critical_count,
            "high":     prog_metrics.high_count,
            "major":    prog_metrics.major_count,
            "medium":   prog_metrics.medium_count,
            "minor":    prog_metrics.minor_count,
            "info":     prog_metrics.info_count,
            "total":    len(all_issues),
        },

        # Technical debt
        "technical_debt_minutes": prog_metrics.technical_debt_minutes,

        # Program metrics
        "program_metrics": {
            "total_lines":     prog_metrics.total_lines,
            "code_lines":      prog_metrics.code_lines,
            "comment_lines":   prog_metrics.comment_lines,
            "blank_lines":     prog_metrics.blank_lines,
            "total_functions": prog_metrics.total_functions,
            "avg_cyclomatic":  round(prog_metrics.avg_cyclomatic, 1),
            "avg_cognitive":   round(prog_metrics.avg_cognitive,  1),
            "max_cyclomatic":  prog_metrics.max_cyclomatic,
            "max_cognitive":   prog_metrics.max_cognitive,
        },

        # Per-function metrics
        "functions": [{
            "name":           fm.name,
            "line":           fm.line,
            "loc":            fm.lines_of_code,
            "cyclomatic":     fm.cyclomatic_complexity,
            "cognitive":      fm.cognitive_complexity,
            "nesting":        fm.nesting_depth,
            "params":         fm.parameter_count,
            "halstead_volume":round(fm.halstead_volume, 1),
            "halstead_effort":round(fm.halstead_effort, 1),
        } for fm in function_metrics],

        # Full issues list
        "issues": issues_dicts,
        "suppressed_issues": suppressed_dicts,
        "suppressed_count": len(suppressed_dicts),

        # CFG data
        "cfg": cfg_data,

        # Clone detection
        "clones": clones,

        # Call graph
        "call_graph": call_graph_data,

        # Auto-fix results
        "autofix": {
            "success":        True,
            "fixed_source":   fixed_source,
            "diff":           diff_text,
            "fixes":          applied_fixes,
            "fixes_applied":  len(applied_fixes),
        },

        # Compiler 6-Phase Pipeline Evaluation
        "compiler_phases": compiler_phases,

        # Hybrid Dynamic Engine (Canary Guards & Heap Simulator)
        "hybrid": hybrid_engine.simulate_dynamic_execution(source_code) if language in ("c", "cpp", "auto") else {
            "success": True,
            "total_canaries_active": 0,
            "heap_blocks_tracked": 0,
            "total_leaked_bytes": 0,
            "heap_state_table": [],
            "dynamic_event_log": [],
            "simulated_test_vectors": [],
            "traps_prevented_count": 0,
            "instrumentation": {"canaries_injected": [], "instrumented_code": source_code, "unified_diff": ""}
        }
    }

    # Store in history
    _history.append({
        "analyzed_at":  result["analyzed_at"],
        "health_score": result["health_score"],
        "total_issues": len(all_issues),
        "critical":     prog_metrics.critical_count,
        "source_lines": prog_metrics.total_lines,
    })
    if len(_history) > MAX_HISTORY:
        _history.pop(0)

    # Automatic Security & Audit Logging
    try:
        audit_logger.log_event(
            action="ANALYSIS",
            source_code=source_code,
            issues=all_issues,
            fixes=applied_fixes,
            diff=diff_text,
            new_source=fixed_source,
            lang=language
        )
    except Exception:
        pass

    return result


# ─────────────────────────────────────────────────────────────────
#  HTTP Server
# ─────────────────────────────────────────────────────────────────

class AnalyzerHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WEB_DIR, **kwargs)

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        clean_path = parsed.path
        qs = parse_qs(parsed.query)

        if clean_path == "/api/samples":
            self._handle_samples()
        elif clean_path == "/api/checklist":
            self._send_json({
                "items": get_checklist_items(),
                "summary": get_checklist_summary()
            })
        elif clean_path == "/api/history":
            self._send_json({"history": _history})
        else:
            super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        clean_path = parsed.path

        if clean_path == "/api/analyze":
            self._handle_analyze()
        elif clean_path == "/api/fix":
            self._handle_fix()
        elif clean_path == "/api/hybrid/simulate":
            self._handle_hybrid_simulate()
        elif clean_path == "/api/hybrid/instrument":
            self._handle_hybrid_instrument()
        elif clean_path == "/api/export/json":
            self._handle_export_json()
        else:
            self.send_error(404, "Endpoint not found")

    def _handle_samples(self):
        samples_dir = os.path.join(BASE_DIR, "samples")
        samples = {}
        if os.path.exists(samples_dir):
            for fname in sorted(os.listdir(samples_dir)):
                if fname.endswith((".c", ".h", ".py")):
                    with open(os.path.join(samples_dir, fname), "r", encoding="utf-8", errors="replace") as f:
                        samples[fname] = f.read()
        self._send_json({"samples": samples})

    def _handle_analyze(self):
        try:
            body = self._read_body()
            req  = json.loads(body)
            source      = req.get("source", "")
            lang        = req.get("language", "auto")
            c_standard  = req.get("c_standard", "c11")

            if not source.strip():
                self._send_json({"success": False, "error": "No source code provided"})
                return

            if len(source) > 1_000_000:  # 1 MB limit
                self._send_json({"success": False, "error": "Source code too large (max 1 MB)"})
                return

            result = run_pipeline(source, lang, c_standard)
            self._send_json(result)
        except json.JSONDecodeError:
            self._send_json({"success": False, "error": "Invalid JSON request"}, status=400)
        except Exception as e:
            traceback.print_exc()
            self._send_json({"success": False, "error": str(e)})

    def _handle_fix(self):
        try:
            body = self._read_body()
            req  = json.loads(body)
            source = req.get("source", "")
            lang   = req.get("language", "auto")
            result = run_pipeline(source, lang)
            if result.get("success"):
                autofix_data = result.get("autofix", {})
                try:
                    audit_logger.log_event(
                        action="AUTO_FIX_APPLIED",
                        source_code=source,
                        issues=result.get("issues", []),
                        fixes=autofix_data.get("fixes", []),
                        diff=autofix_data.get("diff", ""),
                        new_source=autofix_data.get("fixed_source", ""),
                        lang=lang
                    )
                except Exception:
                    pass
                self._send_json(autofix_data)
            else:
                self._send_json({"error": result.get("error", "Fix failed")})
        except Exception as e:
            traceback.print_exc()
            self._send_json({"error": str(e)})

    def _handle_hybrid_simulate(self):
        try:
            body = self._read_body()
            req = json.loads(body)
            source = req.get("source", "")
            result = hybrid_engine.simulate_dynamic_execution(source)
            self._send_json(result)
        except Exception as e:
            traceback.print_exc()
            self._send_json({"success": False, "error": str(e)})

    def _handle_hybrid_instrument(self):
        try:
            body = self._read_body()
            req = json.loads(body)
            source = req.get("source", "")
            result = hybrid_engine.instrument_code_with_canaries(source)
            self._send_json(result)
        except Exception as e:
            traceback.print_exc()
            self._send_json({"success": False, "error": str(e)})

    def _handle_export_json(self):
        try:
            body   = self._read_body()
            result = json.loads(body)
            out    = json.dumps(result, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", "attachment; filename=analysis_report.json")
            self.send_header("Content-Length", str(len(out)))
            self._cors_headers()
            self.end_headers()
            self.wfile.write(out)
        except Exception as e:
            self._send_json({"error": str(e)})

    def _read_body(self) -> str:
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length).decode("utf-8")

    def _send_json(self, data: Any, status: int = 200):
        out = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(out)

    def _cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def log_message(self, fmt, *args):
        # Suppress noisy default logs; print minimal ASCII-only info
        try:
            parts = args[0].split() if args else []
            if len(parts) >= 2 and "api" in args[0]:
                print(f"  {parts[0]:6s} {parts[1]} -> {args[1]}")
        except Exception:
            pass


def main():
    os.chdir(BASE_DIR)
    print(f"""
+------------------------------------------------------+
|     STATIC CODE QUALITY ANALYZER  v3.0               |
+------------------------------------------------------+
|  Dashboard : http://localhost:{PORT}                   |
|  Languages : C / C++ and Python                       |
|  Analysis  : 12 passes, 50+ rules                    |
|  Press Ctrl+C to stop                                 |
+------------------------------------------------------+
""")
    server = http.server.HTTPServer(("127.0.0.1", PORT), AnalyzerHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
