"""
Main CLI Driver — Static Code Quality Analyzer.

Entry point for analyzing C source files.
Orchestrates:
  - Lexing & Tokenization (tokens.py, lexer.py)
  - Syntax Analysis & AST Construction (parser.py, ast_nodes.py)
  - Symbol Table & Type Checking (symbol_table.py, type_checker.py)
  - Control Flow Graph Construction (cfg.py)
  - Control Flow & Data Flow Analysis (analysis.py)
  - ★ NOVELTY 1: Cognitive Complexity Analysis (analysis.py)
  - ★ NOVELTY 2: Auto-Fix Engine & Code Synthesis (autofix.py)
  - ★ BONUS NOVELTY 3: Semantic Code Clone Detection (clones.py)
  - Inter-Procedural Call Graph Analysis (callgraph.py)
  - Multi-Format Reporting (reporter.py)

Compiler Capstone Project.
"""

import sys
import os
import argparse
from typing import List, Tuple, Optional

from tokens import TokenType
from lexer import Lexer
from parser import Parser
from type_checker import TypeChecker
from cfg import CFGBuilder
from analysis import (
    ControlFlowAnalyzer, DataFlowAnalyzer, MetricsAnalyzer,
    StyleAnalyzer, compute_program_metrics, Issue, Severity,
    ProgramMetrics, FunctionMetrics
)
from autofix import AutoFixEngine
from clones import CodeCloneDetector, ClonePair
from callgraph import CallGraphBuilder
from reporter import ConsoleReporter, HTMLReporter, JSONReporter


def analyze_file(filepath: str, verbose: bool = False, run_clones: bool = True,
                 run_fixes: bool = False) -> Tuple[ProgramMetrics, List[FunctionMetrics], List[Issue], Optional[List[ClonePair]], Optional[str], Optional[List]]:
    """Runs the complete analysis pipeline on a single C source file."""

    if not os.path.exists(filepath):
        print(f"Error: File '{filepath}' not found.", file=sys.stderr)
        sys.exit(1)

    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        source_code = f.read()

    source_lines = source_code.splitlines()

    # ----------------------------------------------------
    # Phase 1: Lexical Analysis
    # ----------------------------------------------------
    lexer = Lexer(source_code)
    tokens = lexer.tokenize()

    all_issues: List[Issue] = []
    for err_str in lexer.errors:
        all_issues.append(Issue(
            code="LEX-001",
            severity=Severity.CRITICAL,
            message=str(err_str),
            line=1,
            column=1,
            category="Lexical"
        ))

    # ----------------------------------------------------
    # Phase 2: Syntax Analysis (Parser)
    # ----------------------------------------------------
    parser = Parser(tokens)
    ast = parser.parse()

    for err in parser.errors:
        all_issues.append(Issue(
            code="SYN-001",
            severity=Severity.CRITICAL,
            message=err.message,
            line=err.line,
            column=err.column,
            category="Syntax"
        ))

    if ast is None:
        print("Fatal: Parsing failed, unable to construct AST.", file=sys.stderr)
        return ProgramMetrics(), [], all_issues, None, None, None

    # ----------------------------------------------------
    # Phase 3: Semantic Analysis & Type Checking
    # ----------------------------------------------------
    type_checker = TypeChecker()
    symbol_table, _ = type_checker.check(ast)

    for err in type_checker.errors:
        all_issues.append(Issue(
            code="SEM-001",
            severity=Severity.MAJOR,
            message=err.message,
            line=err.line,
            column=err.column,
            category="Semantic"
        ))

    # ----------------------------------------------------
    # Phase 4 & 5: CFG, Control Flow, Data Flow, Metrics
    # ----------------------------------------------------
    cfa = ControlFlowAnalyzer()
    dfa = DataFlowAnalyzer()
    metrics_analyzer = MetricsAnalyzer()
    style_analyzer = StyleAnalyzer()

    function_metrics: List[FunctionMetrics] = []

    # Analyze AST declarations
    for decl in ast.declarations:
        if hasattr(decl, 'body') and decl.body is not None:
            # Build CFG for function
            cfg_builder = CFGBuilder()
            entry_block = cfg_builder.build(decl)

            # Control Flow Analysis
            cf_issues = cfa.analyze(decl, cfg_builder, entry_block)
            all_issues.extend(cf_issues)

            # Function Metrics (including Cognitive Complexity)
            fm = metrics_analyzer.compute_metrics(decl, tokens)
            function_metrics.append(fm)

    # Whole-program Data Flow Analysis
    df_issues = dfa.analyze(symbol_table)
    all_issues.extend(df_issues)

    # Style Checks across AST
    style_issues = style_analyzer.analyze(ast, source_lines)
    all_issues.extend(style_issues)

    # Program-level aggregate metrics
    prog_metrics = compute_program_metrics(source_lines, tokens, function_metrics, all_issues)

    # ----------------------------------------------------
    # Phase 6: Code Clone Detection (Novelty 3)
    # ----------------------------------------------------
    clones = None
    if run_clones:
        clone_detector = CodeCloneDetector()
        clones = clone_detector.detect_clones(ast)

    # ----------------------------------------------------
    # Phase 7: Auto-Fix Engine (Novelty 2)
    # ----------------------------------------------------
    diff_text = None
    applied_fixes = None
    if run_fixes or any(i.fixable for i in all_issues):
        autofix = AutoFixEngine()
        fixed_source, applied_fixes, diff_text = autofix.fix_program(
            ast, all_issues, source_code
        )

    return prog_metrics, function_metrics, all_issues, clones, diff_text, applied_fixes


def main():
    parser = argparse.ArgumentParser(
        description="Static Code Quality Analyzer — Modern Compiler Project featuring Cognitive Complexity & Auto-Fix Engine."
    )
    parser.add_argument("file", help="C source file to analyze")
    parser.add_argument("--fix", action="store_true", help="Generate and apply automatic fixes to resolve issues")
    parser.add_argument("--diff", action="store_true", help="Show unified diff of proposed auto-fixes")
    parser.add_argument("--in-place", action="store_true", help="Apply auto-fixes directly in-place (overwrites input file)")
    parser.add_argument("--html", type=str, metavar="OUTPUT_HTML", help="Export interactive HTML report to path")
    parser.add_argument("--json", type=str, metavar="OUTPUT_JSON", help="Export machine-readable JSON report to path")
    parser.add_argument("--ast", action="store_true", help="Print Abstract Syntax Tree representation")
    parser.add_argument("--cfg", action="store_true", help="Print Control Flow Graph representation")
    parser.add_argument("--callgraph", action="store_true", help="Display function call graph")
    parser.add_argument("--no-clones", action="store_true", help="Disable semantic code clone detection")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose diagnostic output")

    args = parser.parse_args()

    # Load source
    if not os.path.exists(args.file):
        print(f"Error: Target file '{args.file}' does not exist.", file=sys.stderr)
        sys.exit(1)

    with open(args.file, 'r', encoding='utf-8', errors='replace') as f:
        source_code = f.read()
    source_lines = source_code.splitlines()

    # AST visualization flag
    if args.ast:
        lexer = Lexer(source_code)
        tokens = lexer.tokenize()
        p = Parser(tokens)
        ast = p.parse()
        print("\n--- ABSTRACT SYNTAX TREE (AST) ---")
        print(repr(ast))
        if not args.html and not args.json:
            return

    # Call graph flag
    if args.callgraph:
        lexer = Lexer(source_code)
        tokens = lexer.tokenize()
        p = Parser(tokens)
        ast = p.parse()
        if ast:
            cg = CallGraphBuilder().build(ast)
            print("\n--- FUNCTION CALL GRAPH ---")
            print(cg.to_ascii())
            dead = cg.find_dead_functions()
            if dead:
                print(f"\nUncalled / Dead functions: {', '.join(dead)}")
            recursive = cg.find_recursive_functions()
            if recursive:
                print(f"Recursive functions: {', '.join(recursive)}")
        if not args.html and not args.json:
            return

    # CFG flag
    if args.cfg:
        lexer = Lexer(source_code)
        tokens = lexer.tokenize()
        p = Parser(tokens)
        ast = p.parse()
        if ast:
            print("\n--- CONTROL FLOW GRAPHS ---")
            for decl in ast.declarations:
                if hasattr(decl, 'body') and decl.body:
                    builder = CFGBuilder()
                    builder.build(decl)
                    print(f"\nFunction: {decl.name}")
                    print(builder.to_ascii())
        if not args.html and not args.json:
            return

    # Run complete analysis pipeline
    run_clones = not args.no_clones
    prog_metrics, func_metrics, issues, clones, diff_text, applied_fixes = analyze_file(
        args.file,
        verbose=args.verbose,
        run_clones=run_clones,
        run_fixes=args.fix or args.diff or args.in_place
    )

    # Console Output
    show_diff = args.diff or args.fix
    ConsoleReporter.render(
        args.file,
        source_lines,
        issues,
        prog_metrics,
        func_metrics,
        clones=clones,
        applied_fixes=applied_fixes if args.fix else None,
        diff_text=diff_text if show_diff else None
    )

    # Auto-Fix output files
    if args.fix or args.in_place:
        if diff_text:
            autofix = AutoFixEngine()
            lexer = Lexer(source_code)
            tokens = lexer.tokenize()
            p = Parser(tokens)
            ast = p.parse()
            fixed_source, _, _ = autofix.fix_program(ast, issues, source_code)

            target_out = args.file if args.in_place else f"{args.file}.fixed.c"
            with open(target_out, 'w', encoding='utf-8') as f:
                f.write(fixed_source)
            print(f"Fixed source code written to: {target_out}")
        else:
            print("No auto-fixable issues detected.")

    # HTML Export
    if args.html:
        html_content = HTMLReporter.generate(
            args.file,
            source_lines,
            issues,
            prog_metrics,
            func_metrics,
            clones=clones,
            diff_text=diff_text
        )
        with open(args.html, 'w', encoding='utf-8') as f:
            f.write(html_content)
        print(f"HTML Report generated: {args.html}")

    # JSON Export
    if args.json:
        json_content = JSONReporter.export(
            args.file,
            issues,
            prog_metrics,
            func_metrics,
            clones=clones,
            applied_fixes=applied_fixes
        )
        with open(args.json, 'w', encoding='utf-8') as f:
            f.write(json_content)
        print(f"JSON Report exported: {args.json}")

    # Exit code
    critical_issues = sum(1 for i in issues if i.severity == Severity.CRITICAL)
    if critical_issues > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
