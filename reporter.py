"""
Reporting Engine — Console, HTML, and JSON report generation.

Generates:
  1. Terminal Console Report (rich ANSI color formatting, tables, cards)
  2. Interactive Standalone HTML Report (modern sleek UI, SVG charts, diffs, filters)
  3. JSON Report (standard machine-readable format for CI/CD integration)

Part of the Static Code Quality Analyzer.
"""

import json
from typing import List, Dict, Any, Optional
from analysis import Issue, Severity, ProgramMetrics, FunctionMetrics
from clones import ClonePair


# ================================================================ #
#  Terminal Styling Constants
# ================================================================ #

class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"

    # Foreground
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"

    # Background
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"


# ================================================================ #
#  1. Console Reporter
# ================================================================ #

class ConsoleReporter:
    """Prints formatted reports directly to standard terminal."""

    @staticmethod
    def render(filename: str, source_lines: List[str], issues: List[Issue],
               program_metrics: ProgramMetrics, function_metrics: List[FunctionMetrics],
               clones: Optional[List[ClonePair]] = None,
               applied_fixes: Optional[List[Dict[str, Any]]] = None,
               diff_text: Optional[str] = None):

        print("\n" + "=" * 78)
        print(f"{Color.BOLD}{Color.CYAN}  STATIC CODE QUALITY ANALYZER v2.0 -- REPORT{Color.RESET}")
        print(f"  Target File: {Color.BOLD}{filename}{Color.RESET}")
        print("=" * 78)

        # 1. Health Score Card
        score = program_metrics.health_score
        if score >= 90:
            grade, grade_col = "A+ (EXCELLENT)", Color.GREEN
        elif score >= 80:
            grade, grade_col = "A  (GOOD)", Color.GREEN
        elif score >= 70:
            grade, grade_col = "B  (FAIR)", Color.YELLOW
        elif score >= 60:
            grade, grade_col = "C  (POOR)", Color.YELLOW
        else:
            grade, grade_col = "F  (CRITICAL ISSUES)", Color.RED

        print(f"\n{Color.BOLD}[1] OVERALL HEALTH SCORE:{Color.RESET} {grade_col}{score:.1f}/100 -- {grade}{Color.RESET}")
        print(f"    Lines of Code: {program_metrics.code_lines} code, {program_metrics.comment_lines} comments, {program_metrics.blank_lines} blank (Total: {program_metrics.total_lines})")
        print(f"    Functions Analyzed: {program_metrics.total_functions} | Issues Found: {len(issues)}")

        # 2. Issues Breakdown
        crit_count = sum(1 for i in issues if i.severity == Severity.CRITICAL)
        maj_count = sum(1 for i in issues if i.severity == Severity.MAJOR)
        min_count = sum(1 for i in issues if i.severity == Severity.MINOR)
        info_count = sum(1 for i in issues if i.severity == Severity.INFO)

        print(f"\n{Color.BOLD}[2] ISSUES BREAKDOWN:{Color.RESET}")
        print(f"    {Color.RED}Critical: {crit_count}{Color.RESET}  |  "
              f"{Color.YELLOW}Major: {maj_count}{Color.RESET}  |  "
              f"{Color.BLUE}Minor: {min_count}{Color.RESET}  |  "
              f"{Color.GRAY}Info: {info_count}{Color.RESET}")

        if issues:
            print("\n" + "-" * 78)
            print(f" {Color.BOLD}SEV   CODE     LOCATION     ISSUE DESCRIPTION{Color.RESET}")
            print("-" * 78)

            for issue in issues:
                if issue.severity == Severity.CRITICAL:
                    s_label = f"{Color.RED}CRIT {Color.RESET}"
                elif issue.severity == Severity.MAJOR:
                    s_label = f"{Color.YELLOW}MAJR {Color.RESET}"
                elif issue.severity == Severity.MINOR:
                    s_label = f"{Color.BLUE}MINR {Color.RESET}"
                else:
                    s_label = f"{Color.GRAY}INFO {Color.RESET}"

                loc = f"L{issue.line:03d}:C{issue.column:02d}"
                fix_badge = f" {Color.GREEN}[Fixable]{Color.RESET}" if issue.fixable else ""
                print(f" {s_label} {Color.BOLD}{issue.code:8}{Color.RESET} {Color.CYAN}{loc:12}{Color.RESET} {issue.message}{fix_badge}")

                # Show code snippet if valid line
                if 1 <= issue.line <= len(source_lines):
                    code_snippet = source_lines[issue.line - 1].strip()
                    print(f"       {Color.GRAY}|  Line {issue.line}: {code_snippet}{Color.RESET}")

                if issue.suggestion:
                    print(f"       {Color.GREEN}-> Suggestion: {issue.suggestion}{Color.RESET}")
        else:
            print(f"\n    {Color.GREEN}No static analysis issues found. Clean code!{Color.RESET}")

        # 3. Function Metrics Table (Highlighting NOVELTY 1: Cognitive Complexity)
        if function_metrics:
            print("\n" + "=" * 78)
            print(f"{Color.BOLD}[3] FUNCTION METRICS TABLE  (* Novelty: Cognitive vs Cyclomatic){Color.RESET}")
            print("-" * 78)
            print(f" {'FUNCTION':20} {'LOC':>5} {'CYCLOMATIC':>12} {'* COGNITIVE':>13} {'NESTING':>9} {'STATUS':>12}")
            print("-" * 78)

            for fm in function_metrics:
                # Flag high complexity
                cog_str = str(fm.cognitive_complexity)
                cyc_str = str(fm.cyclomatic_complexity)

                if fm.cognitive_complexity > 15:
                    status = f"{Color.RED}HIGH RISK{Color.RESET}"
                    cog_str = f"{Color.RED}{cog_str}{Color.RESET}"
                elif fm.cognitive_complexity > 8:
                    status = f"{Color.YELLOW}MODERATE{Color.RESET}"
                    cog_str = f"{Color.YELLOW}{cog_str}{Color.RESET}"
                else:
                    status = f"{Color.GREEN}HEALTHY{Color.RESET}"
                    cog_str = f"{Color.GREEN}{cog_str}{Color.RESET}"

                print(f" {Color.BOLD}{fm.name:20}{Color.RESET} {fm.lines_of_code:5d} {cyc_str:>12} {cog_str:>22} {fm.nesting_depth:9d} {status:>21}")

        # 4. Code Clones Table (NOVELTY 3)
        if clones:
            print("\n" + "=" * 78)
            print(f"{Color.BOLD}[4] SEMANTIC CODE CLONE DETECTION (* Novelty: Type-1 & Type-2 Clones){Color.RESET}")
            print("-" * 78)
            for c in clones:
                print(f"  - {Color.YELLOW}{Color.BOLD}{c.clone_type}{Color.RESET}")
                print(f"    Function 1: {c.func1_name} (L{c.func1_lines[0]}-L{c.func1_lines[1]})")
                print(f"    Function 2: {c.func2_name} (L{c.func2_lines[0]}-L{c.func2_lines[1]})")
                print(f"    Similarity: {int(c.similarity*100)}% | Details: {c.description}")

        # 5. Auto-Fix Summary (NOVELTY 2)
        if applied_fixes:
            print("\n" + "=" * 78)
            print(f"{Color.BOLD}[5] AUTO-FIX ENGINE (* Novelty: AST Rewriting & Synthesis){Color.RESET}")
            print("-" * 78)
            for fix in applied_fixes:
                print(f"  {Color.GREEN}[FIXED] [{fix['code']}] at Line {fix['line']}:{Color.RESET} {fix['description']}")

        if diff_text:
            print("\n" + "=" * 78)
            print(f"{Color.BOLD}UNIFIED DIFF OF PROPOSED FIXES:{Color.RESET}")
            print("-" * 78)
            from autofix import AutoFixEngine
            print(AutoFixEngine.colorize_diff(diff_text))

        print("\n" + "=" * 78 + "\n")


# ================================================================ #
#  2. HTML Reporter (Modern, Sleek, Self-Contained)
# ================================================================ #

class HTMLReporter:
    """Generates a standalone, beautiful HTML dashboard report."""

    @staticmethod
    def generate(filename: str, source_lines: List[str], issues: List[Issue],
                 program_metrics: ProgramMetrics, function_metrics: List[FunctionMetrics],
                 clones: Optional[List[ClonePair]] = None,
                 diff_text: Optional[str] = None) -> str:

        crit_count = sum(1 for i in issues if i.severity == Severity.CRITICAL)
        maj_count = sum(1 for i in issues if i.severity == Severity.MAJOR)
        min_count = sum(1 for i in issues if i.severity == Severity.MINOR)
        info_count = sum(1 for i in issues if i.severity == Severity.INFO)

        score = program_metrics.health_score
        score_color = "#10b981" if score >= 80 else ("#f59e0b" if score >= 60 else "#ef4444")

        # Prepare Function table rows
        func_rows = []
        for fm in function_metrics:
            risk_class = "healthy"
            if fm.cognitive_complexity > 15:
                risk_class = "danger"
            elif fm.cognitive_complexity > 8:
                risk_class = "warning"

            func_rows.append(f"""
            <tr>
                <td><strong>{fm.name}</strong></td>
                <td>{fm.lines_of_code}</td>
                <td>{fm.cyclomatic_complexity}</td>
                <td><span class="badge {risk_class}">{fm.cognitive_complexity}</span></td>
                <td>{fm.nesting_depth}</td>
                <td>{fm.halstead_volume:.1f}</td>
            </tr>
            """)

        # Prepare Issue cards
        issue_cards = []
        for idx, issue in enumerate(issues):
            sev_class = issue.severity.lower()
            snippet = ""
            if 1 <= issue.line <= len(source_lines):
                line_code = source_lines[issue.line - 1].strip().replace("<", "&lt;").replace(">", "&gt;")
                snippet = f'<div class="code-snippet"><code>Line {issue.line}: {line_code}</code></div>'

            fix_badge = '<span class="fixable-pill">Auto-Fixable</span>' if issue.fixable else ''

            issue_cards.append(f"""
            <div class="issue-card {sev_class}">
                <div class="issue-header">
                    <span class="badge {sev_class}">{issue.severity}</span>
                    <span class="issue-code">{issue.code}</span>
                    <span class="issue-loc">Line {issue.line}:{issue.column}</span>
                    {fix_badge}
                </div>
                <div class="issue-msg">{issue.message}</div>
                {snippet}
                {f'<div class="issue-suggestion">💡 <strong>Suggestion:</strong> {issue.suggestion}</div>' if issue.suggestion else ''}
            </div>
            """)

        # Clones section
        clones_html = ""
        if clones:
            clone_items = []
            for c in clones:
                clone_items.append(f"""
                <div class="clone-card">
                    <div class="clone-title">⚡ {c.clone_type} (Similarity: {int(c.similarity*100)}%)</div>
                    <div class="clone-body">
                        <div><strong>Function 1:</strong> {c.func1_name} (Lines {c.func1_lines[0]}–{c.func1_lines[1]})</div>
                        <div><strong>Function 2:</strong> {c.func2_name} (Lines {c.func2_lines[0]}–{c.func2_lines[1]})</div>
                        <p class="clone-desc">{c.description}</p>
                    </div>
                </div>
                """)
            clones_html = f"""
            <section class="section">
                <h2>🧬 Semantic Code Clone Detection (Novelty 3)</h2>
                <div class="clone-grid">{''.join(clone_items)}</div>
            </section>
            """

        # Diff section
        diff_html = ""
        if diff_text:
            diff_lines = []
            for line in diff_text.splitlines():
                esc = line.replace("<", "&lt;").replace(">", "&gt;")
                if line.startswith("+"):
                    diff_lines.append(f'<span class="diff-add">{esc}</span>')
                elif line.startswith("-"):
                    diff_lines.append(f'<span class="diff-del">{esc}</span>')
                elif line.startswith("@"):
                    diff_lines.append(f'<span class="diff-hunk">{esc}</span>')
                else:
                    diff_lines.append(f'<span>{esc}</span>')

            diff_html = f"""
            <section class="section">
                <h2>🔧 Auto-Fix Code Diff (Novelty 2)</h2>
                <div class="diff-box">
                    <pre>{'<br>'.join(diff_lines)}</pre>
                </div>
            </section>
            """

        html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Static Code Quality Analyzer Report — {filename}</title>
    <style>
        :root {{
            --bg: #0f172a;
            --surface: #1e293b;
            --surface-border: #334155;
            --text-primary: #f8fafc;
            --text-muted: #94a3b8;
            --accent: #38bdf8;
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --info: #6366f1;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            background: var(--bg);
            color: var(--text-primary);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            padding: 2.5rem 2rem;
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--surface-border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }}
        h1 {{ font-size: 1.8rem; font-weight: 700; color: #fff; }}
        .file-tag {{
            background: #0284c7;
            padding: 0.3rem 0.8rem;
            border-radius: 6px;
            font-size: 0.85rem;
            font-weight: 600;
        }}
        .grid-cards {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.25rem;
            margin-bottom: 2.5rem;
        }}
        .card {{
            background: var(--surface);
            border: 1px solid var(--surface-border);
            border-radius: 12px;
            padding: 1.5rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2);
        }}
        .card-val {{ font-size: 2.2rem; font-weight: 800; margin-top: 0.5rem; }}
        .score-circle {{ color: {score_color}; }}
        .section {{
            background: var(--surface);
            border: 1px solid var(--surface-border);
            border-radius: 12px;
            padding: 1.75rem;
            margin-bottom: 2rem;
        }}
        .section h2 {{
            font-size: 1.35rem;
            font-weight: 600;
            margin-bottom: 1.25rem;
            border-bottom: 1px solid var(--surface-border);
            padding-bottom: 0.75rem;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }}
        th, td {{
            padding: 0.85rem 1rem;
            border-bottom: 1px solid var(--surface-border);
        }}
        th {{ color: var(--text-muted); font-size: 0.85rem; text-transform: uppercase; }}
        .badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 700;
            text-transform: uppercase;
        }}
        .badge.critical, .badge.danger {{ background: rgba(239, 68, 68, 0.2); color: #f87171; }}
        .badge.major, .badge.warning {{ background: rgba(245, 158, 11, 0.2); color: #fbbf24; }}
        .badge.minor, .badge.info {{ background: rgba(99, 102, 241, 0.2); color: #818cf8; }}
        .badge.healthy {{ background: rgba(16, 185, 129, 0.2); color: #34d399; }}
        .fixable-pill {{
            background: rgba(16, 185, 129, 0.25);
            color: #34d399;
            font-size: 0.7rem;
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            margin-left: 0.5rem;
            font-weight: 600;
        }}
        .issue-card {{
            background: #111827;
            border-left: 4px solid #4b5563;
            border-radius: 6px;
            padding: 1rem 1.25rem;
            margin-bottom: 1rem;
        }}
        .issue-card.critical {{ border-left-color: var(--danger); }}
        .issue-card.major {{ border-left-color: var(--warning); }}
        .issue-card.minor {{ border-left-color: var(--info); }}
        .issue-header {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem; }}
        .issue-code {{ font-weight: 700; color: #fff; font-size: 0.9rem; }}
        .issue-loc {{ color: var(--text-muted); font-size: 0.85rem; }}
        .issue-msg {{ font-size: 0.95rem; margin-bottom: 0.5rem; }}
        .code-snippet {{
            background: #1e293b;
            padding: 0.4rem 0.8rem;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.85rem;
            color: #f1f5f9;
            margin-bottom: 0.5rem;
        }}
        .issue-suggestion {{ color: #34d399; font-size: 0.85rem; }}
        .clone-card {{
            background: #111827;
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 1rem;
            margin-bottom: 1rem;
        }}
        .clone-title {{ font-weight: 700; color: #38bdf8; margin-bottom: 0.5rem; }}
        .clone-desc {{ color: var(--text-muted); font-size: 0.85rem; margin-top: 0.5rem; }}
        .diff-box {{
            background: #020617;
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 1rem;
            overflow-x: auto;
            font-family: monospace;
            font-size: 0.85rem;
        }}
        .diff-add {{ color: #34d399; display: block; }}
        .diff-del {{ color: #f87171; display: block; }}
        .diff-hunk {{ color: #38bdf8; display: block; }}
        footer {{
            text-align: center;
            color: var(--text-muted);
            font-size: 0.85rem;
            margin-top: 3rem;
            border-top: 1px solid var(--surface-border);
            padding-top: 1.5rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>Static Code Quality Analyzer</h1>
                <p style="color: var(--text-muted); font-size: 0.9rem;">Compiler Course Capstone Project</p>
            </div>
            <span class="file-tag">{filename}</span>
        </header>

        <div class="grid-cards">
            <div class="card">
                <div style="color: var(--text-muted); font-size: 0.85rem;">HEALTH SCORE</div>
                <div class="card-val score-circle">{score:.1f}/100</div>
            </div>
            <div class="card">
                <div style="color: var(--text-muted); font-size: 0.85rem;">TOTAL ISSUES</div>
                <div class="card-val" style="color: {'#ef4444' if issues else '#10b981'};">{len(issues)}</div>
            </div>
            <div class="card">
                <div style="color: var(--text-muted); font-size: 0.85rem;">CRITICAL / MAJOR</div>
                <div class="card-val" style="color: #f59e0b;">{crit_count + maj_count}</div>
            </div>
            <div class="card">
                <div style="color: var(--text-muted); font-size: 0.85rem;">AVG COGNITIVE COMPLEXITY</div>
                <div class="card-val" style="color: #38bdf8;">{program_metrics.avg_cognitive:.1f}</div>
            </div>
        </div>

        <section class="section">
            <h2>📊 Function Complexity & Metrics (Novelty 1: Cognitive Complexity)</h2>
            <table>
                <thead>
                    <tr>
                        <th>Function</th>
                        <th>LOC</th>
                        <th>Cyclomatic</th>
                        <th>Cognitive</th>
                        <th>Max Nesting</th>
                        <th>Halstead Vol</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(func_rows)}
                </tbody>
            </table>
        </section>

        <section class="section">
            <h2>⚠️ Code Quality & Static Analysis Issues ({len(issues)})</h2>
            {''.join(issue_cards) if issue_cards else '<p style="color: #34d399;">No issues detected! Excellent code health.</p>'}
        </section>

        {clones_html}

        {diff_html}

        <footer>
            Generated by Static Code Quality Analyzer — Featuring Cognitive Complexity, Auto-Fix Engine & Clone Detection.
        </footer>
    </div>
</body>
</html>"""
        return html_template


# ================================================================ #
#  3. JSON Reporter
# ================================================================ #

class JSONReporter:
    """Exports structured analysis results as machine-readable JSON."""

    @staticmethod
    def export(filename: str, issues: List[Issue], program_metrics: ProgramMetrics,
               function_metrics: List[FunctionMetrics],
               clones: Optional[List[ClonePair]] = None,
               applied_fixes: Optional[List[Dict[str, Any]]] = None) -> str:

        data = {
            "file": filename,
            "health_score": round(program_metrics.health_score, 2),
            "metrics": {
                "total_lines": program_metrics.total_lines,
                "code_lines": program_metrics.code_lines,
                "comment_lines": program_metrics.comment_lines,
                "blank_lines": program_metrics.blank_lines,
                "total_functions": program_metrics.total_functions,
                "avg_cyclomatic": round(program_metrics.avg_cyclomatic, 2),
                "avg_cognitive": round(program_metrics.avg_cognitive, 2),
                "max_cyclomatic": program_metrics.max_cyclomatic,
                "max_cognitive": program_metrics.max_cognitive,
            },
            "functions": [
                {
                    "name": fm.name,
                    "loc": fm.lines_of_code,
                    "cyclomatic_complexity": fm.cyclomatic_complexity,
                    "cognitive_complexity": fm.cognitive_complexity,
                    "nesting_depth": fm.nesting_depth,
                    "parameter_count": fm.parameter_count,
                    "halstead_volume": round(fm.halstead_volume, 2),
                    "halstead_difficulty": round(fm.halstead_difficulty, 2),
                    "halstead_effort": round(fm.halstead_effort, 2),
                }
                for fm in function_metrics
            ],
            "issues": [
                {
                    "code": i.code,
                    "severity": i.severity,
                    "message": i.message,
                    "line": i.line,
                    "column": i.column,
                    "category": i.category,
                    "suggestion": i.suggestion,
                    "fixable": i.fixable,
                }
                for i in issues
            ],
            "clones": [
                {
                    "type": c.clone_type,
                    "func1": c.func1_name,
                    "func1_lines": list(c.func1_lines),
                    "func2": c.func2_name,
                    "func2_lines": list(c.func2_lines),
                    "similarity": c.similarity,
                    "description": c.description,
                }
                for c in (clones or [])
            ],
            "applied_fixes": applied_fixes or []
        }

        return json.dumps(data, indent=2)
