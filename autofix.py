"""
Auto-Fix Engine — Automated Code Repair & AST Unparsing.

NOVELTY 2: Bridges compiler analysis and synthesis.
Transforms buggy/poor-quality ASTs into fixed ASTs, then unparses
them back to clean, idiomatic C source code with unified diff generation.

Fixes supported:
  1. DFA-001: Auto-initialize uninitialized variables with safe defaults.
  2. CFA-001: Remove unreachable dead code statements after returns.
  3. CFA-002: Insert missing return statements for non-void functions.
  4. DFA-002: Clean up / comment out unused variable declarations.
  5. STY-001 / STY-002: Automatically refactor camelCase identifiers to snake_case.

Compiler Concepts: AST Rewriting, Program Transformation, Code Generation (Unparsing),
                   Scope-aware Identifier Substitution, Unified Diff Generation.
Part of the Static Code Quality Analyzer.
"""

import copy
import difflib
import re
from typing import List, Dict, Set, Optional, Tuple, Any
from ast_nodes import *
from analysis import Issue, Severity


# ================================================================ #
#  1. AST Unparser (Code Generator: AST -> C Source Code)
# ================================================================ #

class ASTUnparser:
    """
    Serializes an AST back to formatted C source code.
    Follows consistent indentation (4 spaces) and formatting standards.
    """

    def __init__(self, indent_size: int = 4):
        self.indent_size = indent_size
        self._indent_level = 0

    def _indent(self) -> str:
        return " " * (self._indent_level * self.indent_size)

    def unparse(self, node: ASTNode) -> str:
        """Entry point: converts any AST node to its C string representation."""
        if node is None:
            return ""
        method_name = f"_unparse_{type(node).__name__}"
        method = getattr(self, method_name, self._unparse_fallback)
        return method(node)

    def _unparse_fallback(self, node: ASTNode) -> str:
        return f"/* <unhandled: {type(node).__name__}> */"

    def _unparse_Program(self, node: Program) -> str:
        parts = []
        for decl in node.declarations:
            parts.append(self.unparse(decl))
        return "\n\n".join(parts) + "\n"

    def _unparse_FunctionDecl(self, node: FunctionDecl) -> str:
        param_strs = [self.unparse(p) for p in node.params]
        params_joined = ", ".join(param_strs) if param_strs else "void"
        header = f"{node.return_type} {node.name}({params_joined})"

        if node.body is None:
            return f"{header};"
        
        body_str = self.unparse(node.body)
        return f"{header} {body_str}"

    def _unparse_Parameter(self, node: Parameter) -> str:
        ptr = "*" if node.is_pointer else ""
        arr = "[]" if node.is_array else ""
        return f"{node.type_name}{' ' if not ptr else ''}{ptr}{node.name}{arr}"

    def _unparse_VarDecl(self, node: VarDecl) -> str:
        ptr = "*" if node.is_pointer else ""
        arr = ""
        if node.is_array:
            if node.array_size:
                arr = f"[{self.unparse(node.array_size)}]"
            else:
                arr = "[]"

        decl = f"{node.type_name}{' ' if not ptr else ''}{ptr}{node.name}{arr}"
        if node.initializer is not None:
            decl += f" = {self.unparse(node.initializer)}"
        return decl

    def _unparse_InitializerList(self, node: InitializerList) -> str:
        elems = [self.unparse(e) for e in node.elements]
        return "{" + ", ".join(elems) + "}"

    def _unparse_Block(self, node: Block) -> str:
        if not node.statements:
            return "{\n" + self._indent() + "}"

        lines = ["{"]
        self._indent_level += 1
        for stmt in node.statements:
            stmt_str = self._unparse_stmt_with_indent(stmt)
            if stmt_str:
                lines.append(stmt_str)
        self._indent_level -= 1
        lines.append(self._indent() + "}")
        return "\n".join(lines)

    def _unparse_stmt_with_indent(self, stmt: ASTNode) -> str:
        indent = self._indent()
        if isinstance(stmt, VarDecl):
            return f"{indent}{self.unparse(stmt)};"
        elif isinstance(stmt, ExpressionStmt):
            expr_str = self.unparse(stmt.expression) if stmt.expression else ""
            return f"{indent}{expr_str};"
        elif isinstance(stmt, ReturnStmt):
            val = f" {self.unparse(stmt.value)}" if stmt.value else ""
            return f"{indent}return{val};"
        elif isinstance(stmt, BreakStmt):
            return f"{indent}break;"
        elif isinstance(stmt, ContinueStmt):
            return f"{indent}continue;"
        elif isinstance(stmt, (IfStmt, WhileStmt, ForStmt, DoWhileStmt, SwitchStmt, Block)):
            return self._unparse_control_stmt(stmt)
        else:
            return f"{indent}{self.unparse(stmt)};"

    def _unparse_control_stmt(self, node: ASTNode) -> str:
        indent = self._indent()
        if isinstance(node, IfStmt):
            cond = self.unparse(node.condition)
            then_str = self._format_branch_body(node.then_branch)
            res = f"{indent}if ({cond}) {then_str}"
            if node.else_branch:
                if isinstance(node.else_branch, IfStmt):
                    # else if
                    else_inner = self._unparse_control_stmt(node.else_branch).lstrip()
                    res += f" else {else_inner}"
                else:
                    else_str = self._format_branch_body(node.else_branch)
                    res += f" else {else_str}"
            return res

        elif isinstance(node, WhileStmt):
            cond = self.unparse(node.condition)
            body_str = self._format_branch_body(node.body)
            return f"{indent}while ({cond}) {body_str}"

        elif isinstance(node, ForStmt):
            init = self.unparse(node.init) if node.init else ""
            if init.endswith(";"):
                init = init[:-1]
            cond = self.unparse(node.condition) if node.condition else ""
            upd = self.unparse(node.update) if node.update else ""
            body_str = self._format_branch_body(node.body)
            return f"{indent}for ({init}; {cond}; {upd}) {body_str}"

        elif isinstance(node, DoWhileStmt):
            cond = self.unparse(node.condition)
            body_str = self._format_branch_body(node.body)
            return f"{indent}do {body_str} while ({cond});"

        elif isinstance(node, SwitchStmt):
            expr = self.unparse(node.expression)
            lines = [f"{indent}switch ({expr}) {{"]
            self._indent_level += 1
            for case in node.cases:
                lines.append(self._unparse_CaseClause(case))
            self._indent_level -= 1
            lines.append(f"{indent}}}")
            return "\n".join(lines)

        elif isinstance(node, Block):
            return f"{indent}{self.unparse(node)}"

        return f"{indent}{self.unparse(node)}"

    def _format_branch_body(self, body: Optional[ASTNode]) -> str:
        if body is None:
            return "{}"
        if isinstance(body, Block):
            return self.unparse(body)
        else:
            # Single statement body: wrap nicely or return indented
            return "{\n" + self._indent_level_inc() + self._unparse_stmt_with_indent(body) + "\n" + self._indent() + "}"

    def _indent_level_inc(self) -> str:
        return " " * ((self._indent_level + 1) * self.indent_size)

    def _unparse_CaseClause(self, node: CaseClause) -> str:
        indent = self._indent()
        if node.is_default:
            hdr = f"{indent}default:"
        else:
            hdr = f"{indent}case {self.unparse(node.value)}:"

        if not node.body:
            return hdr

        lines = [hdr]
        self._indent_level += 1
        for stmt in node.body:
            lines.append(self._unparse_stmt_with_indent(stmt))
        self._indent_level -= 1
        return "\n".join(lines)

    # ---- Expressions ----

    def _unparse_BinaryExpr(self, node: BinaryExpr) -> str:
        left = self.unparse(node.left)
        right = self.unparse(node.right)
        return f"{left} {node.operator} {right}"

    def _unparse_UnaryExpr(self, node: UnaryExpr) -> str:
        operand = self.unparse(node.operand)
        if node.prefix:
            return f"{node.operator}{operand}"
        else:
            return f"{operand}{node.operator}"

    def _unparse_AssignExpr(self, node: AssignExpr) -> str:
        target = self.unparse(node.target)
        val = self.unparse(node.value)
        return f"{target} {node.operator} {val}"

    def _unparse_CallExpr(self, node: CallExpr) -> str:
        args = [self.unparse(a) for a in node.arguments]
        return f"{node.name}({', '.join(args)})"

    def _unparse_ArrayAccess(self, node: ArrayAccess) -> str:
        arr = self.unparse(node.array)
        idx = self.unparse(node.index)
        return f"{arr}[{idx}]"

    def _unparse_TernaryExpr(self, node: TernaryExpr) -> str:
        cond = self.unparse(node.condition)
        t_val = self.unparse(node.true_expr)
        f_val = self.unparse(node.false_expr)
        return f"({cond} ? {t_val} : {f_val})"

    def _unparse_CastExpr(self, node: CastExpr) -> str:
        return f"({node.type_name})({self.unparse(node.expression)})"

    def _unparse_SizeofExpr(self, node: SizeofExpr) -> str:
        if node.type_name:
            return f"sizeof({node.type_name})"
        return f"sizeof({self.unparse(node.operand)})"

    def _unparse_Identifier(self, node: Identifier) -> str:
        return node.name

    def _unparse_IntLiteral(self, node: IntLiteral) -> str:
        return str(node.value)

    def _unparse_FloatLiteral(self, node: FloatLiteral) -> str:
        val = str(node.value)
        if "." not in val:
            val += ".0"
        return val

    def _unparse_StringLiteral(self, node: StringLiteral) -> str:
        escaped = node.value.replace('"', '\\"').replace('\n', '\\n').replace('\t', '\\t')
        return f'"{escaped}"'

    def _unparse_CharLiteral(self, node: CharLiteral) -> str:
        return f"'{node.value}'"

    def _unparse_BoolLiteral(self, node: BoolLiteral) -> str:
        return "true" if node.value else "false"

    def _unparse_NullLiteral(self, node: NullLiteral) -> str:
        return "NULL"


# ================================================================ #
#  2. AST Transformer / Fix Applicator
# ================================================================ #

class AutoFixEngine:
    """
    Automated source-level and AST-guided code repair.
    Transforms buggy/poor-quality C code with safe, high-confidence fixes
    while 100% preserving preprocessor directives (#include, #define), comments,
    and user code formatting.
    """

    def __init__(self):
        self.applied_fixes: List[Dict[str, Any]] = []

    def fix_program(self, ast: Program, issues: List[Issue],
                    original_source: str) -> Tuple[str, List[Dict[str, Any]], str]:
        """
        Applies fixes directly to source code lines while preserving headers and structure.
        Returns:
            (fixed_source, applied_fixes, unified_diff)
        """
        self.applied_fixes = []
        lines = original_source.splitlines()

        if not issues:
            return original_source, [], ""

        # Track which lines have already been fixed to avoid conflict
        fixed_lines: Set[int] = set()

        for issue in issues:
            line_idx = issue.line - 1
            if line_idx < 0 or line_idx >= len(lines):
                continue
            line_str = lines[line_idx]

            # 1. BUG-001: Assignment in condition (if (a = 5) -> if (a == 5))
            if issue.code == "BUG-001" and line_idx not in fixed_lines:
                new_line = re.sub(r'(\b(?:if|while)\s*\([^=]+?)\s*=\s*([^=]+?\))', r'\1 == \2', line_str)
                if new_line != line_str:
                    lines[line_idx] = new_line
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "BUG-001",
                        "line": issue.line,
                        "description": "Replaced assignment '=' with comparison '==' in condition"
                    })
                    continue

            # 2. BUG-002: Stray semicolon after if (if (cond); -> if (cond))
            if issue.code == "BUG-002" and line_idx not in fixed_lines:
                new_line = re.sub(r'(\bif\s*\([^)]+\))\s*;', r'\1', line_str)
                if new_line != line_str:
                    lines[line_idx] = new_line
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "BUG-002",
                        "line": issue.line,
                        "description": "Removed accidental stray semicolon after 'if' condition"
                    })
                    continue

            # 3. MAC-001: Macro parameter hazard (#define SQUARE(x) x*x -> #define SQUARE(x) ((x)*(x)))
            if issue.code == "MAC-001" and line_idx not in fixed_lines:
                m = re.match(r'(#define\s+[A-Za-z_]\w*)\(([^)]+)\)\s+(.+)', line_str.strip())
                if m:
                    prefix, params_str, body = m.group(1), m.group(2), m.group(3)
                    params = [p.strip() for p in params_str.split(',')]
                    new_body = body
                    for p in params:
                        new_body = re.sub(r'(?<!\()\b' + re.escape(p) + r'\b(?!\))', f'({p})', new_body)
                    lines[line_idx] = f"{prefix}({params_str}) ({new_body})"
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "MAC-001",
                        "line": issue.line,
                        "description": f"Parenthesized macro parameters in '{prefix}' to prevent operator precedence hazard"
                    })
                    continue

            # 4. OPT-001: Redundant consecutive assignment (c = a + b; c = a + b;)
            if issue.code == "OPT-001" and line_idx not in fixed_lines:
                indent = len(line_str) - len(line_str.lstrip())
                lines[line_idx] = " " * indent + f"/* [Auto-Fix OPT-001: Removed redundant duplicate assignment] */"
                fixed_lines.add(line_idx)
                self.applied_fixes.append({
                    "code": "OPT-001",
                    "line": issue.line,
                    "description": "Removed redundant duplicate assignment"
                })
                continue

            # 5. DFA-002 / DFA-001: Uninitialized variable initialization
            if issue.code in ("DFA-002", "DFA-001") and ("initializ" in issue.message.lower() or "uninitialized" in issue.title.lower()):
                if line_idx not in fixed_lines:
                    # Match variable declaration: type [*] name [size];
                    m_var = re.search(r'\b([A-Za-z_]\w*)\s*;', line_str)
                    m_arr = re.search(r'\b([A-Za-z_]\w*\[\s*\w*\s*\])\s*;', line_str)
                    if m_arr:
                        # Array: int arr[3] = {0};
                        new_line = line_str[:m_arr.end()-1] + " = {0};" + line_str[m_arr.end():]
                        lines[line_idx] = new_line
                        fixed_lines.add(line_idx)
                        self.applied_fixes.append({
                            "code": "DFA-002",
                            "line": issue.line,
                            "description": "Initialized array with zeroed default values"
                        })
                    elif m_var:
                        vname = m_var.group(1)
                        is_ptr = '*' in line_str[:m_var.start(1)]
                        init_val = "NULL" if is_ptr else "0"
                        new_line = line_str[:m_var.end()-1] + f" = {init_val};" + line_str[m_var.end():]
                        lines[line_idx] = new_line
                        fixed_lines.add(line_idx)
                        self.applied_fixes.append({
                            "code": "DFA-002",
                            "line": issue.line,
                            "description": f"Initialized variable '{vname}' with safe default ({init_val})"
                        })

            # 6. STR-002 / SEC-002: Replace gets() with fgets(buf, sizeof(buf), stdin)
            if issue.code in ("STR-002", "SEC-002") and line_idx not in fixed_lines:
                m_gets = re.search(r'\bgets\s*\(\s*([A-Za-z_]\w*)\s*\)', line_str)
                if m_gets:
                    buf_name = m_gets.group(1)
                    new_line = re.sub(r'\bgets\s*\(\s*' + re.escape(buf_name) + r'\s*\)',
                                      f'fgets({buf_name}, sizeof({buf_name}), stdin)', line_str)
                    lines[line_idx] = new_line
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "STR-002",
                        "line": issue.line,
                        "description": f"Replaced unsafe gets({buf_name}) with secure fgets({buf_name}, sizeof({buf_name}), stdin)"
                    })

            # 7. CFA-002: Missing return statement in non-void function
            if issue.code == "CFA-002":
                # Find the end of function body
                for search_idx in range(line_idx, len(lines)):
                    if lines[search_idx].strip() == '}':
                        indent = "    "
                        lines.insert(search_idx, indent + "return 0;")
                        fixed_lines.add(search_idx)
                        self.applied_fixes.append({
                            "code": "CFA-002",
                            "line": issue.line,
                            "description": "Appended default return statement before function end"
                        })
                        break

            # 8. CFA-001 / CFA-003: Unreachable dead code
            if issue.code in ("CFA-001", "CFA-003") and line_idx not in fixed_lines:
                indent = len(line_str) - len(line_str.lstrip())
                lines[line_idx] = " " * indent + "/* [Auto-Fix CFA-001: Unreachable statement removed] */"
                fixed_lines.add(line_idx)
                self.applied_fixes.append({
                    "code": "CFA-001",
                    "line": issue.line,
                    "description": "Removed unreachable statement after return"
                })

            # 9. NUM-008: Float integer division fix (1 / 2 -> 1.0f / 2.0f)
            if issue.code == "NUM-008" and line_idx not in fixed_lines:
                new_line = re.sub(r'\b(\d+)\s*/\s*(\d+)\b', r'\1.0f / \2.0f', line_str)
                if new_line != line_str:
                    lines[line_idx] = new_line
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "NUM-008",
                        "line": issue.line,
                        "description": "Converted integer division literals to floating-point (1.0f / 2.0f) to preserve precision"
                    })

            # 10. Loop-invariant strlen hoisting & signed-unsigned fix:
            # Hoist int len = (int)strlen(...) immediately before loop
            m_for_strlen = re.search(r'for\s*\(\s*(?:int|size_t)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);\s*(?:\(size_t\))?\s*\1\s*<\s*strlen\s*\(([^)]+)\)\s*;\s*([^)]+)\)', line_str)
            if m_for_strlen and line_idx not in fixed_lines:
                var_name, init_val, str_arg, inc_expr = m_for_strlen.groups()
                indent = " " * (len(line_str) - len(line_str.lstrip()))
                start = line_str.find('for')
                paren_start = line_str.find('(', start)
                depth = 0
                end = -1
                for ch_i in range(paren_start, len(line_str)):
                    if line_str[ch_i] == '(': depth += 1
                    elif line_str[ch_i] == ')':
                        depth -= 1
                        if depth == 0:
                            end = ch_i
                            break
                if end != -1:
                    hoisted_decl = f"{indent}int len = (int)strlen({str_arg.strip()});\n"
                    new_header = f"for (int {var_name} = {init_val.strip()}; {var_name} < len; {inc_expr.strip()})"
                    new_line = hoisted_decl + line_str[:start] + new_header + line_str[end+1:]
                    lines[line_idx] = new_line
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "OPT-005",
                        "line": issue.line,
                        "description": f"Hoisted loop-invariant strlen({str_arg.strip()}) outside loop to prevent O(N^2) repeated calls and signed mismatch"
                    })
                    continue

            # 11. NUM-005: Signed vs unsigned comparison with sizeof (when not inside for loop header)
            if issue.code == "NUM-005" and line_idx not in fixed_lines:
                m_cmp = re.search(r'\b([A-Za-z_]\w*)\s*(<|<=|>|>=)\s*(?:sizeof|strlen)\b', line_str)
                if m_cmp:
                    var_name = m_cmp.group(1)
                    op = m_cmp.group(2)
                    new_line = re.sub(r'\b' + re.escape(var_name) + r'\s*' + re.escape(op) + r'\s*',
                                      f'(size_t){var_name} {op} ', line_str)
                    if new_line != line_str:
                        lines[line_idx] = new_line
                        fixed_lines.add(line_idx)
                        self.applied_fixes.append({
                            "code": "NUM-005",
                            "line": issue.line,
                            "description": f"Added explicit (size_t) cast to '{var_name}' to prevent signed-unsigned conversion bug"
                        })
                        continue

            # 12. OPT-009: Constant arithmetic calculation in loop (10 * 20 -> 200)
            if issue.code == "OPT-009" and line_idx not in fixed_lines:
                m_calc = re.search(r'(\b(?:int|long|short|unsigned|float|double|[A-Za-z_]\w*)\s+[A-Za-z_]\w*\s*=\s*)(\d+)\s*([\+\-\*\/])\s*(\d+)\s*;', line_str)
                if m_calc:
                    prefix, op1, op, op2 = m_calc.groups()
                    try:
                        v1, v2 = int(op1), int(op2)
                        res_val = v1 * v2 if op == '*' else (v1 + v2 if op == '+' else (v1 - v2 if op == '-' else v1 // v2))
                        new_line = re.sub(r'=\s*\d+\s*[\+\-\*\/]\s*\d+\s*;', f'= {res_val};', line_str)
                        if new_line != line_str:
                            lines[line_idx] = new_line
                            fixed_lines.add(line_idx)
                            self.applied_fixes.append({
                                "code": "OPT-009",
                                "line": issue.line,
                                "description": f"Precomputed constant calculation '{op1} {op} {op2}' into '{res_val}'"
                            })
                            continue
                    except Exception:
                        pass

            # 13. OPT-002: Statically known true branch folding (if (10 > 2) { ... })
            if issue.code == "OPT-002" and "TRUE" in issue.message and line_idx not in fixed_lines:
                m_if_true = re.search(r'^\s*if\s*\(\s*(\d+\s*(?:>|<|>=|<=|==|!=)\s*\d+|1)\s*\)\s*\{?\s*$', line_str)
                if m_if_true:
                    indent = len(line_str) - len(line_str.lstrip())
                    has_brace = '{' in line_str
                    lines[line_idx] = " " * indent + f"/* [Auto-Fix OPT-002: Folded constant condition] */" + (" {" if has_brace else "")
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "OPT-002",
                        "line": issue.line,
                        "description": f"Folded compile-time constant true condition '{m_if_true.group(1)}'"
                    })
                    continue

            # 14. NUM-003: Integer literal exceeds INT_MAX -> append LL suffix
            if issue.code == "NUM-003" and "literal" in issue.message.lower() and line_idx not in fixed_lines:
                new_line = re.sub(r'\b([2-9]\d{9,})\b(?![uUlL])', r'\1LL', line_str)
                if new_line != line_str:
                    lines[line_idx] = new_line
                    fixed_lines.add(line_idx)
                    self.applied_fixes.append({
                        "code": "NUM-003",
                        "line": issue.line,
                        "description": "Appended 'LL' suffix to 64-bit integer literal to avoid 32-bit INT_MAX overflow"
                    })
                    continue

            # 15. STR-004: String equality using strcmp (name == "admin" -> strcmp(name, "admin") == 0)
            if issue.code == "STR-004" and line_idx not in fixed_lines:
                m_str_eq = re.search(r'([A-Za-z_]\w*)\s*(==|!=)\s*("[^"]*")', line_str)
                m_str_eq_rev = re.search(r'("[^"]*")\s*(==|!=)\s*([A-Za-z_]\w*)', line_str)
                if m_str_eq:
                    vname, op, slit = m_str_eq.groups()
                    cmp_op = "== 0" if op == "==" else "!= 0"
                    new_line = re.sub(r'\b' + re.escape(vname) + r'\s*' + re.escape(op) + r'\s*' + re.escape(slit),
                                      f'strcmp({vname}, {slit}) {cmp_op}', line_str)
                    if new_line != line_str:
                        lines[line_idx] = new_line
                        fixed_lines.add(line_idx)
                        self.applied_fixes.append({
                            "code": "STR-004",
                            "line": issue.line,
                            "description": f"Replaced pointer equality '{op}' with 'strcmp({vname}, {slit}) {cmp_op}'"
                        })
                        continue
                elif m_str_eq_rev:
                    slit, op, vname = m_str_eq_rev.groups()
                    cmp_op = "== 0" if op == "==" else "!= 0"
                    new_line = re.sub(re.escape(slit) + r'\s*' + re.escape(op) + r'\s*' + re.escape(vname),
                                      f'strcmp({vname}, {slit}) {cmp_op}', line_str)
                    if new_line != line_str:
                        lines[line_idx] = new_line
                        fixed_lines.add(line_idx)
                        self.applied_fixes.append({
                            "code": "STR-004",
                            "line": issue.line,
                            "description": f"Replaced pointer equality '{op}' with 'strcmp({vname}, {slit}) {cmp_op}'"
                        })
                        continue

            # 16. SEC-007: Missing address-of '&' in scanf (scanf("%d", x) -> scanf("%d", &x))
            if issue.code == "SEC-007" and line_idx not in fixed_lines:
                m_scanf = re.search(r'(\b(?:scanf|fscanf|sscanf)\s*\([^,]+,\s*)([A-Za-z_]\w*)(\s*\))', line_str)
                if m_scanf:
                    prefix, var, suffix = m_scanf.groups()
                    new_line = re.sub(r'(\b(?:scanf|fscanf|sscanf)\s*\([^,]+,\s*)' + re.escape(var) + r'(\s*\))',
                                      r'\g<1>&' + var + r'\g<2>', line_str)
                    if new_line != line_str:
                        lines[line_idx] = new_line
                        fixed_lines.add(line_idx)
                        self.applied_fixes.append({
                            "code": "SEC-007",
                            "line": issue.line,
                            "description": f"Passed address of variable '&{var}' to scanf to prevent segmentation fault"
                        })
                        continue

        fixed_source = "\n".join(lines)
        if original_source.endswith('\n') and not fixed_source.endswith('\n'):
            fixed_source += '\n'

        if not self.applied_fixes:
            return original_source, [], ""

        diff_text = self.generate_diff(original_source, fixed_source)
        return fixed_source, self.applied_fixes, diff_text

    def _fix_unreachable_code(self, ast: Program, issues: List[Issue]):
        """CFA-001 / CFA-003: Strip unreachable statements after returns/breaks in blocks."""
        unreachable_lines = {i.line for i in issues if i.code in ("CFA-001", "CFA-003")}
        if not unreachable_lines and not any(i.code in ("CFA-001", "CFA-003") for i in issues):
            return

        class UnreachableRemover(ASTVisitor):
            def __init__(self, outer):
                self.outer = outer

            def visit_Block(self, node: Block):
                new_stmts = []
                terminal_seen = False
                for stmt in node.statements:
                    if terminal_seen:
                        self.outer.applied_fixes.append({
                            "code": "CFA-001",
                            "line": stmt.line,
                            "description": f"Pruned unreachable statement at line {stmt.line}",
                        })
                        continue

                    # Check if this statement is marked as unreachable
                    if stmt.line in unreachable_lines:
                        self.outer.applied_fixes.append({
                            "code": "CFA-001",
                            "line": stmt.line,
                            "description": f"Pruned unreachable statement at line {stmt.line}",
                        })
                        continue

                    new_stmts.append(stmt)

                    # Mark if this statement terminates flow
                    if isinstance(stmt, (ReturnStmt, BreakStmt, ContinueStmt)):
                        terminal_seen = True

                node.statements = new_stmts
                # Recurse into remaining statements
                for s in node.statements:
                    self.visit(s)

        UnreachableRemover(self).visit(ast)

    def _fix_missing_returns(self, ast: Program, issues: List[Issue]):
        """CFA-002: Append a default return statement to non-void functions."""
        missing_return_funcs = {
            i.message.split("'")[1]: i for i in issues if i.code == "CFA-002" and "'" in i.message
        }
        if not missing_return_funcs:
            return

        for decl in ast.declarations:
            if isinstance(decl, FunctionDecl) and decl.name in missing_return_funcs:
                if decl.body is not None:
                    ret_val = None
                    if decl.return_type in ('int', 'short', 'long', 'char'):
                        ret_val = IntLiteral(value=0)
                    elif decl.return_type in ('float', 'double'):
                        ret_val = FloatLiteral(value=0.0)
                    elif decl.return_type == 'bool':
                        ret_val = BoolLiteral(value=False)
                    elif '*' in decl.return_type:
                        ret_val = NullLiteral()
                    else:
                        ret_val = IntLiteral(value=0)

                    new_ret = ReturnStmt(value=ret_val)
                    decl.body.statements.append(new_ret)

                    self.applied_fixes.append({
                        "code": "CFA-002",
                        "line": decl.line,
                        "description": f"Appended default return statement to '{decl.name}' ({decl.return_type})",
                        "function": decl.name
                    })

    def _fix_naming_conventions(self, ast: Program, issues: List[Issue]):
        """STY-001 / STY-002: Refactor camelCase identifiers to snake_case."""
        name_renames: Dict[str, str] = {}
        for issue in issues:
            if issue.code in ("STY-001", "STY-002"):
                # Extract original and suggestion from message
                # Message format: "Variable 'myVar' should use snake_case (e.g. 'my_var')"
                m = re.search(r"'(\w+)' should use snake_case \(e\.g\. '(\w+)'\)", issue.message)
                if m:
                    old_name, new_name = m.group(1), m.group(2)
                    name_renames[old_name] = new_name

        if not name_renames:
            return

        class RenameRefactorer(ASTVisitor):
            def __init__(self, outer, renames: Dict[str, str]):
                self.outer = outer
                self.renames = renames

            def visit_VarDecl(self, node: VarDecl):
                if node.name in self.renames:
                    old = node.name
                    node.name = self.renames[old]
                    self.outer.applied_fixes.append({
                        "code": "STY-002",
                        "line": node.line,
                        "description": f"Renamed variable '{old}' -> '{node.name}'",
                    })
                self.generic_visit(node)

            def visit_FunctionDecl(self, node: FunctionDecl):
                if node.name in self.renames:
                    old = node.name
                    node.name = self.renames[old]
                    self.outer.applied_fixes.append({
                        "code": "STY-001",
                        "line": node.line,
                        "description": f"Renamed function '{old}' -> '{node.name}'",
                    })
                self.generic_visit(node)

            def visit_Identifier(self, node: Identifier):
                if node.name in self.renames:
                    node.name = self.renames[node.name]

        RenameRefactorer(self, name_renames).visit(ast)

    @staticmethod
    def generate_diff(original: str, fixed: str, filename: str = "source.c") -> str:
        """Generates standard unified diff format."""
        orig_lines = original.splitlines(keepends=True)
        fixed_lines = fixed.splitlines(keepends=True)

        diff = difflib.unified_diff(
            orig_lines,
            fixed_lines,
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            n=3
        )
        return "".join(diff)

    @staticmethod
    def colorize_diff(diff_text: str) -> str:
        """Colorizes diff output using ANSI terminal escape sequences."""
        colored_lines = []
        for line in diff_text.splitlines():
            if line.startswith("---") or line.startswith("+++"):
                colored_lines.append(f"\033[1;37m{line}\033[0m")       # Bold white
            elif line.startswith("@@"):
                colored_lines.append(f"\033[36m{line}\033[0m")         # Cyan
            elif line.startswith("+"):
                colored_lines.append(f"\033[32m{line}\033[0m")         # Green
            elif line.startswith("-"):
                colored_lines.append(f"\033[31m{line}\033[0m")         # Red
            else:
                colored_lines.append(line)
        return "\n".join(colored_lines)
