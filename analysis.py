"""
Comprehensive Static Code Quality Analysis Engine — v3.0

Analyzer classes:
  1.  ControlFlowAnalyzer   - Unreachable code, missing returns, dead code
  2.  DataFlowAnalyzer      - Uninit vars, unused vars, dead stores
  3.  MetricsAnalyzer       - Cyclomatic, Cognitive, Halstead, LOC, nesting
  4.  StyleAnalyzer         - Naming conventions, magic numbers
  5.  SafetyAnalyzer        - Div-by-zero, array bounds, assignment-in-cond
  6.  OptimizationAnalyzer  - Dead stores, constant folding, macro hazards,
                              nested loops, I/O in loops
  7.  MemorySafetyAnalyzer  - malloc/free, null-deref, double-free, leaks
  8.  SecurityAnalyzer      - Format strings, unsafe funcs, hardcoded secrets
  9.  ArithmeticAnalyzer    - Float equality, invalid shifts, overflow
  10. ResourceAnalyzer      - File leaks, unchecked fopen, double-close
  11. StringSafetyAnalyzer  - strcpy/gets/unbounded scanf, overlapping memcpy
  12. ComplexityEstimator   - O(n), O(n^2), O(n^3), recursion heuristics
  13. QualityScorer         - 6-dimension composite 0-100 score
"""

import re
import math
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set, Tuple, Any
from ast_nodes import (
    ASTNode, Program, FunctionDecl, VarDecl, Parameter, Block,
    IfStmt, WhileStmt, ForStmt, DoWhileStmt, SwitchStmt, CaseClause,
    ReturnStmt, BreakStmt, ContinueStmt, ExpressionStmt,
    BinaryExpr, UnaryExpr, AssignExpr, CallExpr, TernaryExpr,
    CastExpr, SizeofExpr, ArrayAccess,
    Identifier, IntLiteral, FloatLiteral, StringLiteral,
    CharLiteral, BoolLiteral, NullLiteral,
    InitializerList
)
from cfg import CFGBuilder, BasicBlock
from symbol_table import SymbolTable, Symbol
from tokens import Token, TokenType


# ================================================================ #
#  Severity & Issue Model
# ================================================================ #

class Severity:
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MAJOR    = "MAJOR"
    MEDIUM   = "MEDIUM"
    MINOR    = "MINOR"
    INFO     = "INFO"


@dataclass
class Issue:
    """A single analysis finding with full diagnostic metadata."""
    code: str
    severity: str
    message: str
    line: int
    column: int
    category: str
    title: str = ""
    suggestion: str = ""
    snippet: str = ""
    explanation: str = ""
    fix_classification: str = ""
    confidence: str = "HIGH"
    references: str = ""
    fixable: bool = False

    def __repr__(self):
        return f"[{self.severity}] {self.code} L{self.line}: {self.message}"


# ================================================================ #
#  1. Control Flow Analysis
# ================================================================ #

class ControlFlowAnalyzer:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, func: FunctionDecl, cfg_builder: CFGBuilder,
                entry: BasicBlock) -> List[Issue]:
        self.issues = []
        if entry is None:
            return self.issues
        self._check_unreachable(cfg_builder, entry)
        if func.return_type not in ('void', 'void*'):
            self._check_missing_return(func, cfg_builder, entry)
        if func.body:
            self._check_dead_code_after_return(func.body)
            self._check_ignored_returns(func.body)
        return self.issues

    def _check_unreachable(self, cfg_builder, entry):
        reachable = cfg_builder.get_reachable_blocks(entry)
        for block in cfg_builder.get_all_blocks():
            if block not in reachable and block.statements:
                fs = block.statements[0]
                self.issues.append(Issue(
                    code="CFA-001", severity=Severity.MAJOR,
                    title="Unreachable code",
                    message="Unreachable code detected",
                    line=fs.line, column=fs.column,
                    category="Control Flow",
                    suggestion="Remove unreachable code or fix control flow logic",
                    explanation="Code that can never execute wastes space and may indicate a logic error.",
                    fix_classification="safe", confidence="HIGH", fixable=True
                ))

    def _check_missing_return(self, func, cfg_builder, entry):
        exit_blocks = [b for b in cfg_builder.get_all_blocks() if b.is_exit]
        for exit_block in exit_blocks:
            for pred in exit_block.predecessors:
                has_return = any(isinstance(s, ReturnStmt) for s in pred.statements)
                if not has_return and not pred.is_entry:
                    self.issues.append(Issue(
                        code="CFA-002", severity=Severity.MAJOR,
                        title="Missing return statement",
                        message=f"Function '{func.name}' may not return a value on all paths",
                        line=func.line, column=func.column,
                        category="Control Flow",
                        suggestion=f"Add 'return 0;' at the end of '{func.name}'",
                        explanation="Non-void function falling off the end is UB in C99+.",
                        fix_classification="approval_required", confidence="MEDIUM", fixable=True
                    ))
                    return

    def _check_dead_code_after_return(self, node):
        if isinstance(node, Block):
            found_term = False
            for stmt in node.statements:
                if found_term:
                    self.issues.append(Issue(
                        code="CFA-003", severity=Severity.MAJOR,
                        title="Dead code after return/break",
                        message="Dead code after return/break/continue statement",
                        line=stmt.line, column=stmt.column,
                        category="Control Flow",
                        suggestion="Remove dead code or restructure control flow",
                        explanation="Code after return/break/continue can never execute.",
                        fix_classification="safe", confidence="HIGH", fixable=True
                    ))
                    break
                if isinstance(stmt, (ReturnStmt, BreakStmt, ContinueStmt)):
                    found_term = True
                else:
                    self._check_dead_code_after_return(stmt)
        elif isinstance(node, IfStmt):
            if node.then_branch: self._check_dead_code_after_return(node.then_branch)
            if node.else_branch: self._check_dead_code_after_return(node.else_branch)
        elif isinstance(node, (WhileStmt, DoWhileStmt)):
            if node.body: self._check_dead_code_after_return(node.body)
        elif isinstance(node, ForStmt):
            if node.body: self._check_dead_code_after_return(node.body)
        elif isinstance(node, SwitchStmt):
            for case in node.cases:
                self._check_dead_code_after_return(Block(statements=case.body))

    def _check_ignored_returns(self, node):
        if node is None: return
        if isinstance(node, Block):
            for s in node.statements:
                if isinstance(s, ExpressionStmt) and isinstance(s.expression, CallExpr):
                    fn = s.expression.name
                    skip = {'printf', 'fprintf', 'sprintf', 'snprintf', 'puts', 'putchar', 'free', 'exit', 'perror', 'memset', 'memcpy', 'strcpy', 'strcat'}
                    if fn not in skip:
                        self.issues.append(Issue(
                            code="LOG-004", severity=Severity.MINOR,
                            title="Ignored return value",
                            message=f"Return value of function '{fn}()' is discarded",
                            line=s.line, column=s.column, category="Logic",
                            suggestion=f"Store or verify the return value of '{fn}()'",
                            explanation="Calling a function without using its return value can leave errors unhandled or results lost.",
                            fix_classification="approval_required", confidence="MEDIUM"
                        ))
                self._check_ignored_returns(s)
        elif isinstance(node, IfStmt):
            if node.then_branch: self._check_ignored_returns(node.then_branch)
            if node.else_branch: self._check_ignored_returns(node.else_branch)
        elif isinstance(node, (WhileStmt, ForStmt, DoWhileStmt)):
            if node.body: self._check_ignored_returns(node.body)


# ================================================================ #
#  2. Data Flow Analysis
# ================================================================ #

class DataFlowAnalyzer:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, target) -> List[Issue]:
        self.issues = []
        if isinstance(target, SymbolTable):
            symbol_table = target
        else:
            from type_checker import TypeChecker
            tc = TypeChecker()
            prog = target if isinstance(target, Program) else Program(declarations=[target])
            symbol_table, _ = tc.check(prog)

        for sym in symbol_table.get_all_variables():
            if sym.is_parameter:
                continue
            if not sym.is_used and not sym.name.startswith('_'):
                self.issues.append(Issue(
                    code="DFA-001", severity=Severity.MINOR,
                    title="Unused variable",
                    message=f"Variable '{sym.name}' is declared but never used",
                    line=sym.line, column=sym.column,
                    category="Data Flow",
                    suggestion=f"Remove '{sym.name}' or prefix with '_' to suppress",
                    explanation="Unused variables waste memory and suggest incomplete logic.",
                    fix_classification="safe", confidence="HIGH", fixable=True
                ))
            if not sym.is_initialized and sym.is_used:
                self.issues.append(Issue(
                    code="DFA-002", severity=Severity.CRITICAL,
                    title="Uninitialized variable read",
                    message=f"Variable '{sym.name}' may be used before initialization",
                    line=sym.line, column=sym.column,
                    category="Data Flow",
                    suggestion=f"Initialize: {sym.type_name} {sym.name} = 0;",
                    explanation="Reading an uninitialized variable is undefined behavior in C.",
                    fix_classification="approval_required", confidence="HIGH", fixable=True
                ))
            if sym.is_initialized and not sym.is_used and sym.is_assigned:
                self.issues.append(Issue(
                    code="DFA-003", severity=Severity.MINOR,
                    title="Dead store",
                    message=f"Variable '{sym.name}' assigned a value that is never read (dead store)",
                    line=sym.line, column=sym.column,
                    category="Data Flow",
                    suggestion=f"Remove assignment to '{sym.name}' or use the value",
                    explanation="Dead stores waste CPU cycles with no observable effect.",
                    fix_classification="approval_required", confidence="MEDIUM"
                ))

        for sym in symbol_table.get_all_functions():
            if not sym.is_used and sym.name != 'main':
                self.issues.append(Issue(
                    code="DFA-004", severity=Severity.MINOR,
                    title="Unused function",
                    message=f"Function '{sym.name}' is defined but never called",
                    line=sym.line, column=sym.column,
                    category="Data Flow",
                    suggestion=f"Remove '{sym.name}' or add 'static' qualifier",
                    explanation="Unused functions increase binary size and may indicate dead logic.",
                    fix_classification="manual"
                ))
        return self.issues


# ================================================================ #
#  3. Code Quality Metrics (Cyclomatic + Cognitive + Halstead)
# ================================================================ #

@dataclass
class FunctionMetrics:
    name: str
    line: int
    loc: int = 0
    cyclomatic_complexity: int = 1
    cognitive_complexity: int = 0
    max_nesting_depth: int = 0
    param_count: int = 0
    halstead_operators: Dict[str, int] = field(default_factory=dict)
    halstead_operands:  Dict[str, int] = field(default_factory=dict)

    @property
    def halstead_vocabulary(self):
        return len(self.halstead_operators) + len(self.halstead_operands)

    @property
    def halstead_length(self):
        return sum(self.halstead_operators.values()) + sum(self.halstead_operands.values())

    @property
    def halstead_volume(self):
        n, N = self.halstead_vocabulary, self.halstead_length
        return N * math.log2(n) if n > 0 else 0

    @property
    def halstead_difficulty(self):
        n1 = len(self.halstead_operators)
        n2 = len(self.halstead_operands)
        N2 = sum(self.halstead_operands.values())
        return (n1 / 2) * (N2 / n2) if n2 else 0

    @property
    def lines_of_code(self):
        return self.loc

    @property
    def parameter_count(self):
        return self.param_count

    @property
    def nesting_depth(self):
        return self.max_nesting_depth

    @property
    def halstead_effort(self):
        return self.halstead_difficulty * self.halstead_volume


class MetricsAnalyzer:
    def __init__(self, source_lines=None):
        self.source_lines = source_lines or []
        self.issues: List[Issue] = []
        self.max_cyclomatic = 10
        self.max_cognitive  = 15
        self.max_func_len   = 50
        self.max_nesting    = 4
        self.max_params     = 5

    def compute_metrics(self, func: FunctionDecl, tokens=None) -> FunctionMetrics:
        return self._analyze_function(func)

    def _analyze_function(self, func: FunctionDecl) -> FunctionMetrics:
        m = FunctionMetrics(name=func.name, line=func.line, param_count=len(func.params))
        m.loc = self._count_stmts(func.body)
        m.cyclomatic_complexity = self._cyclomatic(func.body)
        m.cognitive_complexity  = self._cognitive(func.body)
        m.max_nesting_depth     = self._nesting(func.body, 0)
        self._halstead(func.body, m)

        if m.cyclomatic_complexity > self.max_cyclomatic:
            self.issues.append(Issue(
                code="MET-001", severity=Severity.MAJOR,
                title="High cyclomatic complexity",
                message=f"'{func.name}' cyclomatic complexity {m.cyclomatic_complexity} > {self.max_cyclomatic}",
                line=func.line, column=func.column, category="Metrics",
                suggestion="Extract conditional branches into helper functions",
                explanation="High CC makes testing and maintenance exponentially harder.",
                fix_classification="manual"
            ))
        if m.cognitive_complexity > self.max_cognitive:
            self.issues.append(Issue(
                code="MET-002", severity=Severity.MAJOR,
                title="High cognitive complexity",
                message=f"'{func.name}' cognitive complexity {m.cognitive_complexity} > {self.max_cognitive}",
                line=func.line, column=func.column, category="Metrics",
                suggestion="Reduce nesting, extract helpers, simplify boolean expressions",
                explanation="Cognitive complexity measures human readability (SonarSource, 2017).",
                fix_classification="manual"
            ))
        if m.loc > self.max_func_len:
            self.issues.append(Issue(
                code="MET-003", severity=Severity.MINOR,
                title="Function too long",
                message=f"'{func.name}' is {m.loc} lines long (threshold: {self.max_func_len})",
                line=func.line, column=func.column, category="Metrics",
                suggestion="Break into smaller, focused functions (Single Responsibility Principle)",
                fix_classification="manual"
            ))
        if m.max_nesting_depth > self.max_nesting:
            self.issues.append(Issue(
                code="MET-004", severity=Severity.MAJOR,
                title="Excessive nesting depth",
                message=f"'{func.name}' nesting depth {m.max_nesting_depth} > {self.max_nesting}",
                line=func.line, column=func.column, category="Metrics",
                suggestion="Use early returns (guard clauses) to reduce nesting",
                fix_classification="manual"
            ))
        if m.param_count > self.max_params:
            self.issues.append(Issue(
                code="MET-005", severity=Severity.MINOR,
                title="Too many parameters",
                message=f"'{func.name}' has {m.param_count} parameters (threshold: {self.max_params})",
                line=func.line, column=func.column, category="Metrics",
                suggestion="Group related parameters into a struct",
                fix_classification="manual"
            ))
        return m

    def _cyclomatic(self, node, cc=1):
        if node is None: return cc
        if isinstance(node, Block):
            for s in node.statements: cc = self._cyclomatic(s, cc)
        elif isinstance(node, IfStmt):
            cc += 1
            cc = self._cyclomatic(node.then_branch, cc)
            if node.else_branch: cc = self._cyclomatic(node.else_branch, cc)
        elif isinstance(node, (WhileStmt, ForStmt, DoWhileStmt)):
            cc += 1
            cc = self._cyclomatic(node.body, cc)
        elif isinstance(node, SwitchStmt):
            for case in node.cases:
                if not case.is_default: cc += 1
                for s in case.body: cc = self._cyclomatic(s, cc)
        elif isinstance(node, BinaryExpr) and node.operator in ('&&', '||'):
            cc += 1
            cc = self._cyclomatic(node.left, cc)
            cc = self._cyclomatic(node.right, cc)
        elif isinstance(node, TernaryExpr):
            cc += 1
        return cc

    def _cognitive(self, node, nesting=0):
        if node is None: return 0
        t = 0
        if isinstance(node, Block):
            for s in node.statements: t += self._cognitive(s, nesting)
        elif isinstance(node, IfStmt):
            t += 1 + nesting + self._bool_seq(node.condition)
            t += self._cognitive(node.then_branch, nesting + 1)
            if node.else_branch:
                if isinstance(node.else_branch, IfStmt):
                    t += 1 + self._bool_seq(node.else_branch.condition)
                    t += self._cognitive(node.else_branch.then_branch, nesting + 1)
                    if node.else_branch.else_branch:
                        t += self._cognitive(node.else_branch.else_branch, nesting)
                else:
                    t += 1 + self._cognitive(node.else_branch, nesting + 1)
        elif isinstance(node, (WhileStmt, DoWhileStmt)):
            t += 1 + nesting + self._bool_seq(node.condition)
            t += self._cognitive(node.body, nesting + 1)
        elif isinstance(node, ForStmt):
            t += 1 + nesting
            if node.condition: t += self._bool_seq(node.condition)
            t += self._cognitive(node.body, nesting + 1)
        elif isinstance(node, SwitchStmt):
            t += 1 + nesting
            for case in node.cases:
                for s in case.body: t += self._cognitive(s, nesting + 1)
        elif isinstance(node, TernaryExpr):
            t += 1 + nesting
        elif isinstance(node, ExpressionStmt):
            if node.expression: t += self._bool_seq(node.expression)
        return t

    def _bool_seq(self, node):
        if not isinstance(node, BinaryExpr): return 0
        if node.operator not in ('&&', '||'):
            return self._bool_seq(node.left) + self._bool_seq(node.right)
        ops = []
        self._collect_ops(node, ops)
        if not ops: return 0
        cnt = 1
        for i in range(1, len(ops)):
            if ops[i] != ops[i-1]: cnt += 1
        return cnt

    def _collect_ops(self, node, ops):
        if isinstance(node, BinaryExpr) and node.operator in ('&&', '||'):
            self._collect_ops(node.left, ops)
            ops.append(node.operator)
            self._collect_ops(node.right, ops)

    def _nesting(self, node, d):
        if node is None: return d
        md = d
        if isinstance(node, Block):
            for s in node.statements: md = max(md, self._nesting(s, d))
        elif isinstance(node, IfStmt):
            md = max(md, self._nesting(node.then_branch, d + 1))
            if node.else_branch: md = max(md, self._nesting(node.else_branch, d + 1))
        elif isinstance(node, (WhileStmt, DoWhileStmt)):
            md = max(md, self._nesting(node.body, d + 1))
        elif isinstance(node, ForStmt):
            md = max(md, self._nesting(node.body, d + 1))
        elif isinstance(node, SwitchStmt):
            for case in node.cases:
                for s in case.body: md = max(md, self._nesting(s, d + 1))
        return md

    def _count_stmts(self, node):
        if node is None: return 0
        c = 0
        if isinstance(node, Block):
            for s in node.statements: c += self._count_stmts(s)
        elif isinstance(node, IfStmt):
            c += 1 + self._count_stmts(node.then_branch)
            if node.else_branch: c += 1 + self._count_stmts(node.else_branch)
        elif isinstance(node, (WhileStmt, ForStmt, DoWhileStmt)):
            c += 1 + self._count_stmts(node.body)
        elif isinstance(node, SwitchStmt):
            c += 1
            for case in node.cases:
                c += 1
                for s in case.body: c += self._count_stmts(s)
        else:
            c += 1
        return c

    def _halstead(self, node, m):
        if node is None: return
        H = m.halstead_operators
        D = m.halstead_operands
        if isinstance(node, BinaryExpr):
            H[node.operator] = H.get(node.operator, 0) + 1
            self._halstead(node.left, m); self._halstead(node.right, m)
        elif isinstance(node, UnaryExpr):
            op = ('pre_' if node.prefix else 'post_') + node.operator
            H[op] = H.get(op, 0) + 1
            self._halstead(node.operand, m)
        elif isinstance(node, AssignExpr):
            H[node.operator] = H.get(node.operator, 0) + 1
            self._halstead(node.target, m); self._halstead(node.value, m)
        elif isinstance(node, Identifier):
            D[node.name] = D.get(node.name, 0) + 1
        elif isinstance(node, (IntLiteral, FloatLiteral)):
            k = str(node.value)
            D[k] = D.get(k, 0) + 1
        elif isinstance(node, StringLiteral):
            k = f'"{node.value}"'
            D[k] = D.get(k, 0) + 1
        elif isinstance(node, CallExpr):
            H[f'call:{node.name}'] = H.get(f'call:{node.name}', 0) + 1
            for a in node.arguments: self._halstead(a, m)
        elif isinstance(node, Block):
            for s in node.statements: self._halstead(s, m)
        elif isinstance(node, IfStmt):
            H['if'] = H.get('if', 0) + 1
            self._halstead(node.condition, m); self._halstead(node.then_branch, m)
            if node.else_branch:
                H['else'] = H.get('else', 0) + 1
                self._halstead(node.else_branch, m)
        elif isinstance(node, WhileStmt):
            H['while'] = H.get('while', 0) + 1
            self._halstead(node.condition, m); self._halstead(node.body, m)
        elif isinstance(node, ForStmt):
            H['for'] = H.get('for', 0) + 1
            self._halstead(node.body, m)
        elif isinstance(node, ReturnStmt):
            H['return'] = H.get('return', 0) + 1
            self._halstead(node.value, m)
        elif isinstance(node, VarDecl):
            if node.initializer:
                H['='] = H.get('=', 0) + 1
                D[node.name] = D.get(node.name, 0) + 1
                self._halstead(node.initializer, m)
        elif isinstance(node, ExpressionStmt):
            self._halstead(node.expression, m)
        elif isinstance(node, TernaryExpr):
            H['?:'] = H.get('?:', 0) + 1
            self._halstead(node.condition, m)
            self._halstead(node.true_expr, m)
            self._halstead(node.false_expr, m)
        elif isinstance(node, ArrayAccess):
            H['[]'] = H.get('[]', 0) + 1
            self._halstead(node.array, m); self._halstead(node.index, m)
        elif isinstance(node, DoWhileStmt):
            H['do-while'] = H.get('do-while', 0) + 1
            self._halstead(node.body, m); self._halstead(node.condition, m)
        elif isinstance(node, SwitchStmt):
            H['switch'] = H.get('switch', 0) + 1
            self._halstead(node.expression, m)
            for case in node.cases:
                for s in case.body: self._halstead(s, m)


# ================================================================ #
#  4. Style Analyzer
# ================================================================ #

class StyleChecker:
    def __init__(self):
        self.issues: List[Issue] = []
        self.func_re = re.compile(r'^[a-z][a-zA-Z0-9_]*$')
        self.var_re  = re.compile(r'^[a-z_][a-zA-Z0-9_]*$')
        self.magic_whitelist = {0, 1, -1, 2, 10, 100}

    def analyze(self, program, tokens_or_lines=None) -> List[Issue]:
        self.issues = []
        for decl in program.declarations:
            if isinstance(decl, FunctionDecl):
                self._check_func_name(decl)
                if decl.body: self._check_body(decl.body)
            elif isinstance(decl, VarDecl):
                self._check_var_name(decl)
        self._check_magic_numbers(program)
        return self.issues

    def _check_func_name(self, func):
        if func.name != 'main' and not self.func_re.match(func.name):
            self.issues.append(Issue(
                code="STY-001", severity=Severity.INFO,
                title="Naming convention violation",
                message=f"Function '{func.name}' should use camelCase or snake_case",
                line=func.line, column=func.column, category="Style",
                suggestion=f"Rename to '{self._snake(func.name)}'",
                fix_classification="safe", fixable=True
            ))
        for p in func.params:
            if p.name and not self.var_re.match(p.name):
                self.issues.append(Issue(
                    code="STY-002", severity=Severity.INFO,
                    title="Parameter naming convention",
                    message=f"Parameter '{p.name}' should use snake_case",
                    line=p.line, column=p.column, category="Style",
                    suggestion=f"Rename to '{self._snake(p.name)}'",
                    fix_classification="safe"
                ))

    def _check_var_name(self, var):
        if not self.var_re.match(var.name):
            self.issues.append(Issue(
                code="STY-003", severity=Severity.INFO,
                title="Variable naming convention",
                message=f"Variable '{var.name}' should use camelCase or snake_case",
                line=var.line, column=var.column, category="Style",
                suggestion=f"Rename to '{self._snake(var.name)}'",
                fix_classification="safe", fixable=True
            ))

    def _check_body(self, node):
        if isinstance(node, Block):
            for s in node.statements: self._check_body(s)
        elif isinstance(node, VarDecl): self._check_var_name(node)
        elif isinstance(node, IfStmt):
            self._check_body(node.then_branch)
            if node.else_branch: self._check_body(node.else_branch)
        elif isinstance(node, (WhileStmt, DoWhileStmt)):
            self._check_body(node.body)
        elif isinstance(node, ForStmt):
            if node.init and isinstance(node.init, VarDecl): self._check_var_name(node.init)
            self._check_body(node.body)
        elif isinstance(node, SwitchStmt):
            for case in node.cases:
                for s in case.body: self._check_body(s)

    def _check_magic_numbers(self, node):
        if node is None: return
        if isinstance(node, IntLiteral):
            try:
                if int(node.value) not in self.magic_whitelist:
                    self.issues.append(Issue(
                        code="STY-004", severity=Severity.MINOR,
                        title="Magic number",
                        message=f"Magic number {node.value} should be a named constant",
                        line=node.line, column=node.column, category="Style",
                        suggestion=f"#define CONSTANT_NAME {node.value}",
                        fix_classification="approval_required"
                    ))
            except: pass
        for k in vars(node):
            v = getattr(node, k)
            if isinstance(v, ASTNode): self._check_magic_numbers(v)
            elif isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._check_magic_numbers(i)

    def _snake(self, name):
        r = re.sub(r'([A-Z])', r'_\1', name).lower().strip('_')
        return re.sub(r'_+', '_', r)

StyleAnalyzer = StyleChecker


# ================================================================ #
#  5. Safety Analyzer (div-by-zero, bounds, assignment-in-cond)
# ================================================================ #

class SafetyAnalyzer:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, ast) -> List[Issue]:
        self.issues = []
        if not ast: return self.issues
        self._walk(ast, {}, {})
        return self.issues

    def _walk(self, node, consts, arrays):
        if node is None: return

        if isinstance(node, VarDecl):
            if node.is_array and node.array_size and isinstance(node.array_size, IntLiteral):
                try: arrays[node.name] = int(node.array_size.value)
                except: pass
            elif node.initializer and isinstance(node.initializer, IntLiteral):
                try: consts[node.name] = int(node.initializer.value)
                except: pass

        if isinstance(node, AssignExpr) and isinstance(node.target, Identifier) and isinstance(node.value, IntLiteral):
            try: consts[node.target.name] = int(node.value.value)
            except: pass

        # UB-001: Unsequenced modification (e.g. i = i++ or x = ++x)
        if isinstance(node, AssignExpr) and isinstance(node.target, Identifier):
            t_name = node.target.name
            def has_unsequenced_op(expr):
                if expr is None: return False
                if isinstance(expr, UnaryExpr) and expr.operator in ('++', '--'):
                    if isinstance(expr.operand, Identifier) and expr.operand.name == t_name:
                        return True
                for f in getattr(expr, '__dataclass_fields__', {}):
                    v = getattr(expr, f, None)
                    if isinstance(v, list):
                        if any(has_unsequenced_op(item) for item in v if isinstance(item, ASTNode)):
                            return True
                    elif isinstance(v, ASTNode):
                        if has_unsequenced_op(v): return True
                return False
            if has_unsequenced_op(node.value):
                self.issues.append(Issue(
                    code="UB-001", severity=Severity.CRITICAL,
                    title="Unsequenced modification of scalar object",
                    message=f"Modifying '{t_name}' multiple times without an intervening sequence point — undefined behavior",
                    line=node.line, column=node.column, category="Undefined Behavior",
                    suggestion=f"Separate assignment and side-effect: '{t_name}++;' or '{t_name} = expr;'",
                    explanation="In C99 §6.5, modifying an object and reading/modifying it again in unsequenced expressions produces undefined behavior (CERT EXP30-C).",
                    fix_classification="manual", confidence="HIGH"
                ))

        # Assignment in condition
        if isinstance(node, (IfStmt, WhileStmt)):
            cond = node.condition
            if isinstance(cond, AssignExpr) and cond.operator == "=":
                var = cond.target.name if isinstance(cond.target, Identifier) else "variable"
                val = str(cond.value.value) if isinstance(cond.value, IntLiteral) else "expr"
                self.issues.append(Issue(
                    code="BUG-001", severity=Severity.MAJOR,
                    title="Assignment in condition",
                    message=f"'=' used in condition for '{var}' — did you mean '=='?",
                    line=cond.line or node.line, column=cond.column or node.column,
                    category="Logic",
                    suggestion=f"Use '==' for comparison: if ({var} == {val})",
                    explanation="= in condition always evaluates to the assigned value, not a comparison.",
                    fix_classification="approval_required", confidence="HIGH", fixable=True
                ))

            # Impossible / contradictory condition check
            self._check_impossible_condition(cond)

        # Empty if body (accidental semicolon)
        if isinstance(node, IfStmt):
            if isinstance(node.then_branch, Block) and len(node.then_branch.statements) == 0:
                self.issues.append(Issue(
                    code="BUG-002", severity=Severity.MAJOR,
                    title="Empty if body — accidental semicolon",
                    message="If statement has empty body due to stray semicolon; following block executes unconditionally",
                    line=node.then_branch.line or node.line, column=node.then_branch.column or node.column, category="Logic",
                    suggestion="Remove stray semicolon after 'if (...)'",
                    explanation="An empty if body is usually caused by an accidental semicolon.",
                    fix_classification="approval_required", fixable=True
                ))

        # Empty loop body (accidental semicolon on while/for)
        if isinstance(node, (WhileStmt, ForStmt)):
            if isinstance(node.body, Block) and len(node.body.statements) == 0:
                self.issues.append(Issue(
                    code="LOG-005", severity=Severity.HIGH,
                    title="Empty loop body — accidental semicolon",
                    message="Loop has empty body due to stray semicolon; block below executes once after loop terminates",
                    line=node.body.line or node.line, column=node.body.column or node.column, category="Logic",
                    suggestion="Remove accidental stray semicolon immediately following loop condition",
                    explanation="A stray semicolon after while/for makes loop body empty, often causing infinite loops.",
                    fix_classification="approval_required", fixable=True
                ))

        # Division by zero
        if isinstance(node, BinaryExpr) and node.operator in ('/', '%'):
            rhs, is_zero, zname = node.right, False, ""
            if isinstance(rhs, IntLiteral):
                try:
                    if int(rhs.value) == 0: is_zero, zname = True, "0"
                except: pass
            elif isinstance(rhs, Identifier) and rhs.name in consts and consts[rhs.name] == 0:
                is_zero, zname = True, rhs.name
            elif isinstance(rhs, BinaryExpr) and rhs.operator == '-':
                # Identical identifiers or constants: b - b, x - x
                if isinstance(rhs.left, Identifier) and isinstance(rhs.right, Identifier) and rhs.left.name == rhs.right.name:
                    is_zero, zname = True, f"{rhs.left.name} - {rhs.right.name}"
                elif isinstance(rhs.left, IntLiteral) and isinstance(rhs.right, IntLiteral):
                    try:
                        if int(rhs.left.value) == int(rhs.right.value):
                            is_zero, zname = True, f"{rhs.left.value} - {rhs.right.value}"
                    except: pass
            if is_zero:
                self.issues.append(Issue(
                    code="DIV-001", severity=Severity.CRITICAL,
                    title="Division by zero",
                    message=f"Divisor '{zname}' evaluates to 0 — undefined behavior / SIGFPE crash",
                    line=node.line, column=node.column, category="Safety",
                    suggestion=f"Guard with 'if ({zname} != 0)' before dividing",
                    explanation="Integer division or modulo by zero is undefined behavior (C99 §6.5.5).",
                    fix_classification="manual", confidence="HIGH"
                ))

        # Array out of bounds (literal index)
        if isinstance(node, ArrayAccess) and isinstance(node.array, Identifier) and isinstance(node.index, IntLiteral):
            arr, idx = node.array.name, None
            try: idx = int(node.index.value)
            except: pass
            if arr in arrays and idx is not None:
                sz = arrays[arr]
                if idx < 0 or idx >= sz:
                    self.issues.append(Issue(
                        code="ARR-001", severity=Severity.CRITICAL,
                        title="Array index out of bounds",
                        message=f"Index {idx} out of bounds for '{arr}[{sz}]' (valid: 0..{sz-1})",
                        line=node.line or node.index.line, column=node.column or node.index.column,
                        category="Safety",
                        suggestion=f"Ensure index is in range [0, {sz-1}]",
                        explanation="Out-of-bounds access corrupts memory — undefined behavior.",
                        fix_classification="manual", confidence="HIGH"
                    ))

        # Off-by-one loop indexing on arrays
        if isinstance(node, ForStmt):
            self._check_for_bounds(node, arrays)

        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._walk(i, consts, arrays)
            elif isinstance(v, ASTNode):
                self._walk(v, consts, arrays)

    def _check_impossible_condition(self, cond):
        if cond is None: return
        if isinstance(cond, BinaryExpr) and cond.operator == '&&':
            preds = {}
            def extract(c):
                if isinstance(c, BinaryExpr):
                    if c.operator == '&&':
                        extract(c.left); extract(c.right)
                    elif c.operator in ('>', '>=', '<', '<=', '=='):
                        if isinstance(c.left, Identifier) and isinstance(c.right, IntLiteral):
                            try: preds.setdefault(c.left.name, []).append((c.operator, int(c.right.value)))
                            except: pass
                        elif isinstance(c.right, Identifier) and isinstance(c.left, IntLiteral):
                            rev = {'>': '<', '>=': '<=', '<': '>', '<=': '>=', '==': '=='}
                            try: preds.setdefault(c.right.name, []).append((rev[c.operator], int(c.left.value)))
                            except: pass
            extract(cond)
            for var, op_vals in preds.items():
                gt_vals = [v for op, v in op_vals if op in ('>', '>=')]
                lt_vals = [v for op, v in op_vals if op in ('<', '<=')]
                if gt_vals and lt_vals:
                    max_gt = max(gt_vals)
                    min_lt = min(lt_vals)
                    if max_gt >= min_lt:
                        self.issues.append(Issue(
                            code="LOG-002", severity=Severity.MAJOR,
                            title="Impossible condition",
                            message=f"Condition on '{var}' ({var} > {max_gt} && {var} < {min_lt}) is contradictory and can never be true",
                            line=cond.line, column=cond.column, category="Logic",
                            suggestion=f"Review range logic for '{var}' — check if '||' was intended instead of '&&'",
                            explanation="An integer variable cannot simultaneously be greater than a larger value and less than a smaller value.",
                            fix_classification="manual", confidence="HIGH"
                        ))

    def _check_for_bounds(self, for_stmt: ForStmt, arrays: Dict[str, int]):
        cond = for_stmt.condition
        if isinstance(cond, BinaryExpr) and cond.operator in ('<=', '<'):
            var_name = cond.left.name if isinstance(cond.left, Identifier) else None
            limit_val = None
            if isinstance(cond.right, IntLiteral):
                try: limit_val = int(cond.right.value)
                except: pass
            if var_name and limit_val is not None:
                max_idx = limit_val if cond.operator == '<=' else limit_val - 1
                def check_access(body_node):
                    if body_node is None: return
                    if isinstance(body_node, ArrayAccess):
                        if isinstance(body_node.array, Identifier) and isinstance(body_node.index, Identifier):
                            arr_name = body_node.array.name
                            if body_node.index.name == var_name and arr_name in arrays:
                                sz = arrays[arr_name]
                                if max_idx >= sz:
                                    self.issues.append(Issue(
                                        code="ARR-002", severity=Severity.CRITICAL,
                                        title="Off-by-one array bounds error",
                                        message=f"Loop condition '{var_name} {cond.operator} {limit_val}' accesses index {max_idx}, exceeding bounds of '{arr_name}[{sz}]' (valid: 0..{sz-1})",
                                        line=body_node.line or for_stmt.line, column=body_node.column or for_stmt.column,
                                        category="Safety",
                                        suggestion=f"Change loop termination condition to '{var_name} < {sz}'",
                                        explanation="Using '<=' with the array length causes an off-by-one write or read past the array buffer.",
                                        fix_classification="approval_required", confidence="HIGH"
                                    ))
                    for fn in getattr(body_node, '__dataclass_fields__', {}):
                        v = getattr(body_node, fn, None)
                        if isinstance(v, list):
                            for i in v:
                                if isinstance(i, ASTNode): check_access(i)
                        elif isinstance(v, ASTNode): check_access(v)
                check_access(for_stmt.body)


# ================================================================ #
#  6. Optimization Analyzer
# ================================================================ #

class OptimizationAnalyzer:
    def __init__(self, raw_tokens=None):
        self.raw_tokens = raw_tokens or []
        self.issues: List[Issue] = []

    def analyze(self, ast) -> List[Issue]:
        self.issues = []
        if not ast: return self.issues
        self._macros()
        self._dead_stores(ast)
        self._const_folding(ast)
        self._nested_conds(ast)
        self._loop_issues(ast)
        self._redundant_inits(ast)
        return self.issues

    def _macros(self):
        for tok in self.raw_tokens:
            if tok.type != TokenType.PREPROCESSOR: continue
            text = tok.value.strip()
            m = re.match(r'#define\s+([A-Za-z_]\w*)\(([^)]+)\)\s+(.+)', text)
            if not m: continue
            mname, pstr, body = m.group(1), m.group(2), m.group(3).strip()
            for param in [p.strip() for p in pstr.split(',')]:
                pat = r'(?<!\()\b' + re.escape(param) + r'\b(?!\))'
                if re.search(pat, body):
                    fixed = re.sub(r'\b' + re.escape(param) + r'\b', f'({param})', body)
                    self.issues.append(Issue(
                        code="MAC-001", severity=Severity.CRITICAL,
                        title="Macro parameter hazard",
                        message=f"Macro '{mname}({pstr})' has unparenthesized '{param}' in '{body}'",
                        line=tok.line, column=tok.column,
                        category="Macro Safety",
                        suggestion=f"Use: #define {mname}({pstr}) (({fixed}))",
                        explanation=f"'{mname}(a+b)' expands to '{body}' without wrapping — precedence hazard.",
                        fix_classification="approval_required", confidence="HIGH", fixable=True
                    ))
                    break

    def _dead_stores(self, node):
        if isinstance(node, Block):
            prev = None
            for stmt in node.statements:
                cur = None
                if isinstance(stmt, ExpressionStmt) and isinstance(stmt.expression, AssignExpr):
                    if isinstance(stmt.expression.target, Identifier):
                        cur = stmt.expression.target.name
                if cur and cur == prev:
                    self.issues.append(Issue(
                        code="OPT-001", severity=Severity.MAJOR,
                        title="Redundant dead store",
                        message=f"Dead store to '{cur}' — overwritten consecutively without being read",
                        line=stmt.line, column=stmt.column, category="Optimization",
                        suggestion=f"Remove duplicate assignment to '{cur}'",
                        explanation="First assignment is never read and can be removed.",
                        fix_classification="approval_required", confidence="HIGH", fixable=True
                    ))
                prev = cur
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._dead_stores(i)
            elif isinstance(v, ASTNode):
                self._dead_stores(v)

    def _const_folding(self, node):
        consts: Dict[str, int] = {}

        def ev(e):
            if isinstance(e, IntLiteral):
                try: return int(e.value)
                except: return None
            if isinstance(e, Identifier) and e.name in consts: return consts[e.name]
            if isinstance(e, BinaryExpr):
                l, r = ev(e.left), ev(e.right)
                if l is not None and r is not None:
                    ops = {'+': l+r, '-': l-r, '*': l*r, '==': int(l==r), '!=': int(l!=r), '<': int(l<r), '>': int(l>r)}
                    if e.operator == '/' and r != 0: return l // r
                    return ops.get(e.operator)
            return None

        def walk(n):
            if n is None: return
            if isinstance(n, VarDecl) and n.initializer:
                v = ev(n.initializer)
                if v is not None: consts[n.name] = v
            elif isinstance(n, ExpressionStmt) and isinstance(n.expression, AssignExpr):
                a = n.expression
                if isinstance(a.target, Identifier):
                    v = ev(a.value)
                    if v is not None: consts[a.target.name] = v
            elif isinstance(n, IfStmt):
                cv = ev(n.condition)
                if cv is not None:
                    self.issues.append(Issue(
                        code="OPT-002", severity=Severity.INFO,
                        title="Statically known branch",
                        message=f"Condition evaluates to {'TRUE' if cv else 'FALSE'} at compile time — foldable",
                        line=n.condition.line or n.line, column=n.condition.column or n.column,
                        category="Optimization",
                        suggestion="Fold branch into control flow or remove dead branch",
                        explanation="Constant folding eliminates branches known at compile time.",
                        fix_classification="approval_required", confidence="HIGH", fixable=True
                    ))
            for fn in getattr(n, '__dataclass_fields__', {}):
                v = getattr(n, fn, None)
                if isinstance(v, list):
                    for i in v:
                        if isinstance(i, ASTNode): walk(i)
                elif isinstance(v, ASTNode): walk(v)

        walk(node)

    def _nested_conds(self, node):
        if isinstance(node, IfStmt):
            outer = node.condition
            inner_if = None
            if isinstance(node.then_branch, Block) and len(node.then_branch.statements) == 1:
                if isinstance(node.then_branch.statements[0], IfStmt):
                    inner_if = node.then_branch.statements[0]
            elif isinstance(node.then_branch, IfStmt):
                inner_if = node.then_branch
            if inner_if:
                inner = inner_if.condition
                if (isinstance(outer, BinaryExpr) and outer.operator == '!=' and
                    isinstance(inner, BinaryExpr) and inner.operator == '>'):
                    if (isinstance(outer.left, Identifier) and isinstance(inner.left, Identifier) and
                        outer.left.name == inner.left.name and
                        isinstance(outer.right, IntLiteral) and outer.right.value == 0 and
                        isinstance(inner.right, IntLiteral) and inner.right.value == 0):
                        var = outer.left.name
                        self.issues.append(Issue(
                            code="OPT-003", severity=Severity.INFO,
                            title="Redundant nested condition",
                            message=f"if ({var} != 0) subsumes if ({var} > 0) — simplifiable",
                            line=node.line, column=node.column, category="Optimization",
                            suggestion=f"Simplify into: if ({var} > 0)",
                            explanation="Outer condition is strictly implied by inner — redundant.",
                            fix_classification="approval_required", confidence="HIGH", fixable=True
                        ))
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._nested_conds(i)
            elif isinstance(v, ASTNode): self._nested_conds(v)

    def _loop_issues(self, node):
        self._nested_loops(node, 0)
        self._io_in_loops(node, False)
        self._loop_invariants(node)

    def _nested_loops(self, node, depth):
        if node is None: return
        LT = (WhileStmt, ForStmt, DoWhileStmt)
        if isinstance(node, LT):
            depth += 1
            if depth == 2:
                self.issues.append(Issue(
                    code="OPT-004", severity=Severity.INFO,
                    title="Nested loop — O(n²) estimate",
                    message="Nested loops — estimated O(n²) time complexity",
                    line=node.line, column=node.column, category="Performance",
                    suggestion="Consider hoisting inner work or using more efficient algorithms",
                    explanation="Nested loops over n elements each give O(n²).",
                    fix_classification="manual", confidence="MEDIUM"
                ))
            elif depth == 3:
                self.issues.append(Issue(
                    code="OPT-005", severity=Severity.MAJOR,
                    title="Triple-nested loop — O(n³) estimate",
                    message="Triple-nested loops — estimated O(n³) time complexity",
                    line=node.line, column=node.column, category="Performance",
                    suggestion="Refactor with better algorithms or data structures",
                    explanation="O(n³) is rarely acceptable for n > 500.",
                    fix_classification="manual", confidence="MEDIUM"
                ))
            body = getattr(node, 'body', None)
            if body: self._nested_loops(body, depth)
        elif isinstance(node, Block):
            for s in node.statements: self._nested_loops(s, depth)
        elif isinstance(node, IfStmt):
            if node.then_branch: self._nested_loops(node.then_branch, depth)
            if node.else_branch: self._nested_loops(node.else_branch, depth)

    def _io_in_loops(self, node, in_loop):
        if node is None: return
        LT = (WhileStmt, ForStmt, DoWhileStmt)
        if isinstance(node, LT):
            body = getattr(node, 'body', None)
            if body: self._io_in_loops(body, True)
        elif isinstance(node, ExpressionStmt) and in_loop:
            if isinstance(node.expression, CallExpr):
                io = {'printf', 'fprintf', 'fwrite', 'putchar', 'puts', 'fputc', 'fputs'}
                if node.expression.name in io:
                    self.issues.append(Issue(
                        code="OPT-006", severity=Severity.INFO,
                        title="I/O inside loop",
                        message=f"I/O call '{node.expression.name}()' inside loop — performance bottleneck",
                        line=node.line, column=node.column, category="Performance",
                        suggestion="Batch output into string buffer and print once outside the loop",
                        explanation="Repeated I/O calls inside tight loops dominate runtime.",
                        fix_classification="manual", confidence="MEDIUM"
                    ))
        elif isinstance(node, Block):
            for s in node.statements: self._io_in_loops(s, in_loop)
        elif isinstance(node, IfStmt):
            if node.then_branch: self._io_in_loops(node.then_branch, in_loop)
            if node.else_branch: self._io_in_loops(node.else_branch, in_loop)

    def _loop_invariants(self, node):
        if node is None: return
        if isinstance(node, ForStmt):
            outer_iter = node.init.name if (isinstance(node.init, VarDecl)) else None
            self._scan_for_invariants(node.body, outer_iter)
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._loop_invariants(i)
            elif isinstance(v, ASTNode):
                self._loop_invariants(v)

    def _scan_for_invariants(self, body_node, outer_iter):
        if body_node is None: return
        # Inner loop
        if isinstance(body_node, ForStmt):
            inner_iter = body_node.init.name if (isinstance(body_node.init, VarDecl)) else None
            if inner_iter:
                def check_inner(n):
                    if n is None: return
                    if isinstance(n, ExpressionStmt) and isinstance(n.expression, CallExpr):
                        for arg in n.expression.arguments:
                            if isinstance(arg, BinaryExpr):
                                used = set()
                                self._collect_vars(arg, used)
                                if used and inner_iter not in used:
                                    self.issues.append(Issue(
                                        code="OPT-008", severity=Severity.INFO,
                                        title="Loop-invariant computation in nested loop",
                                        message=f"Computation inside inner loop does not depend on '{inner_iter}' and is repeatedly calculated every iteration",
                                        line=n.line, column=n.column, category="Performance",
                                        suggestion=f"Hoist invariant computation outside the '{inner_iter}' loop",
                                        explanation="Hoisting invariant calculations out of nested loops avoids repeated identical computations.",
                                        fix_classification="approval_required", confidence="HIGH"
                                    ))
                    for fn in getattr(n, '__dataclass_fields__', {}):
                        v = getattr(n, fn, None)
                        if isinstance(v, list):
                            for i in v:
                                if isinstance(i, ASTNode): check_inner(i)
                        elif isinstance(v, ASTNode): check_inner(v)
                check_inner(body_node.body)

        # Constant computations inside loop: int x = 10 * 20;
        if isinstance(body_node, VarDecl) and isinstance(body_node.initializer, BinaryExpr):
            if isinstance(body_node.initializer.left, IntLiteral) and isinstance(body_node.initializer.right, IntLiteral):
                self.issues.append(Issue(
                    code="OPT-009", severity=Severity.INFO,
                    title="Loop-invariant constant computation",
                    message=f"Calculation '{body_node.initializer.left.value} * {body_node.initializer.right.value}' is constant and can be hoisted outside loop",
                    line=body_node.line, column=body_node.column, category="Performance",
                    suggestion="Compute constant outside the loop to avoid redundant re-evaluation",
                    explanation="Constant expressions in loops can be precomputed once before loop entry.",
                    fix_classification="approval_required", confidence="HIGH"
                ))

        for fn in getattr(body_node, '__dataclass_fields__', {}):
            v = getattr(body_node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._scan_for_invariants(i, outer_iter)
            elif isinstance(v, ASTNode): self._scan_for_invariants(v, outer_iter)

    def _collect_vars(self, node, used: Set[str]):
        if node is None: return
        if isinstance(node, Identifier):
            used.add(node.name)
        elif isinstance(node, ArrayAccess) and isinstance(node.array, Identifier):
            used.add(node.array.name)
            self._collect_vars(node.index, used)
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._collect_vars(i, used)
            elif isinstance(v, ASTNode): self._collect_vars(v, used)

    def _redundant_inits(self, node):
        if isinstance(node, Block):
            for i, stmt in enumerate(node.statements):
                if isinstance(stmt, VarDecl) and stmt.initializer is not None:
                    vname = stmt.name
                    for next_s in node.statements[i+1:]:
                        if isinstance(next_s, ExpressionStmt) and isinstance(next_s.expression, AssignExpr):
                            if isinstance(next_s.expression.target, Identifier) and next_s.expression.target.name == vname:
                                self.issues.append(Issue(
                                    code="OPT-007", severity=Severity.INFO,
                                    title="Overwritten initial assignment",
                                    message=f"Initial value assigned to '{vname}' is overwritten before being read",
                                    line=stmt.line, column=stmt.column, category="Optimization",
                                    suggestion="Declare variable without initializer or remove redundant first assignment",
                                    explanation="Writing an initial value that is immediately overwritten with no intermediate read is a dead store.",
                                    fix_classification="approval_required", confidence="HIGH"
                                ))
                                break
                        reads = set()
                        self._collect_vars(next_s, reads)
                        if vname in reads:
                            break
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._redundant_inits(i)
            elif isinstance(v, ASTNode): self._redundant_inits(v)


# ================================================================ #
#  7. Memory Safety Analyzer
# ================================================================ #

class MemorySafetyAnalyzer:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, ast, source_lines=None) -> List[Issue]:
        self.issues = []
        if not ast: return self.issues
        if isinstance(ast, Program):
            for decl in ast.declarations:
                if isinstance(decl, FunctionDecl) and decl.body:
                    self._analyze_function(decl)
        return self.issues

    def _analyze_function(self, func: FunctionDecl):
        alloc: Dict[str, Tuple[int, int]] = {}      # var -> (line, col)
        freed: Dict[str, int] = {}                  # var -> freed_line
        null_ptrs: Dict[str, int] = {}              # var -> assigned_null_line
        aliases: Dict[str, Set[str]] = {}           # src -> set of aliases
        null_ok: Set[str] = set()                   # vars that have been null-checked
        returned_ptrs: Set[str] = set()
        local_vars: Set[str] = set()                # local variable names
        ptr_vars: Set[str] = set()                  # pointer variable names
        stack_arrays: Set[str] = set()              # stack array names

        def scan_stmts(stmts):
            for stmt in stmts:
                visit_stmt(stmt)

        def check_sizeof_ptr(call_node, line, col):
            if isinstance(call_node, CallExpr) and call_node.name in ('malloc', 'calloc', 'realloc', 'memset'):
                for a in call_node.arguments:
                    if isinstance(a, SizeofExpr) and isinstance(a.operand, Identifier) and a.operand.name in ptr_vars:
                        self.issues.append(Issue(
                            code="MEM-009", severity=Severity.HIGH,
                            title="Incorrect sizeof(pointer) in allocation or memset",
                            message=f"'sizeof({a.operand.name})' returns pointer size (8 bytes), not allocated array size",
                            line=line, column=col, category="Memory Safety",
                            suggestion=f"Use 'sizeof(*{a.operand.name})' or buffer length in elements",
                            explanation="Using sizeof(pointer) instead of element size or array size allocates an undersized buffer (CWE-467 / CERT EXP44-C).",
                            fix_classification="approval_required", confidence="HIGH"
                        ))

        def visit_stmt(node):
            if node is None: return

            # Track variable declaration
            if isinstance(node, VarDecl):
                local_vars.add(node.name)
                if node.is_pointer: ptr_vars.add(node.name)
                if node.is_array: stack_arrays.add(node.name)

                init_call = node.initializer
                if isinstance(init_call, CastExpr): init_call = init_call.expression
                if isinstance(init_call, CallExpr):
                    check_sizeof_ptr(init_call, node.line, node.column)

                # NULL initialization: int *p = NULL;
                if isinstance(node.initializer, NullLiteral) or (isinstance(node.initializer, Identifier) and node.initializer.name == 'NULL'):
                    null_ptrs[node.name] = node.line
                elif isinstance(init_call, CallExpr) and init_call.name in ('malloc', 'calloc', 'realloc'):
                    alloc[node.name] = (node.line, node.column)
                    self.issues.append(Issue(
                        code="MEM-001", severity=Severity.HIGH,
                        title="Unchecked allocation result",
                        message=f"'{init_call.name}()' result assigned to '{node.name}' without NULL check",
                        line=node.line, column=node.column, category="Memory Safety",
                        suggestion=f"if ({node.name} == NULL) {{ perror(\"malloc\"); exit(1); }}",
                        explanation="malloc/calloc/realloc returns NULL on failure — unchecked causes null pointer crash.",
                        fix_classification="approval_required", confidence="HIGH"
                    ))
                elif isinstance(node.initializer, Identifier):
                    # Pointer alias: char *q = p;
                    src = node.initializer.name
                    if src in alloc or src in aliases or node.is_pointer:
                        aliases.setdefault(src, set()).add(node.name)
                        if src in null_ptrs:
                            null_ptrs[node.name] = node.line

            # Track assignment: p = NULL, q = p, or dereference write *p = 10
            if isinstance(node, ExpressionStmt) and isinstance(node.expression, AssignExpr):
                assign = node.expression
                val_call = assign.value
                if isinstance(val_call, CastExpr): val_call = val_call.expression
                if isinstance(val_call, CallExpr):
                    check_sizeof_ptr(val_call, node.line, node.column)
                # Dereference target: *p = 10
                if isinstance(assign.target, UnaryExpr) and assign.target.operator == '*':
                    if isinstance(assign.target.operand, Identifier):
                        pname = assign.target.operand.name
                        if pname in null_ptrs:
                            self.issues.append(Issue(
                                code="MEM-004", severity=Severity.CRITICAL,
                                title="Null pointer dereference",
                                message=f"Dereferencing pointer '{pname}' which is initialized to NULL (causes segmentation fault)",
                                line=node.line, column=node.column, category="Memory Safety",
                                suggestion=f"Ensure '{pname}' points to valid allocated memory before dereferencing",
                                explanation="Dereferencing NULL leads to an immediate runtime crash (SIGSEGV).",
                                fix_classification="manual", confidence="HIGH"
                            ))
                        elif pname in alloc and pname not in null_ok:
                            self.issues.append(Issue(
                                code="MEM-005", severity=Severity.HIGH,
                                title="Dereferencing unchecked allocation",
                                message=f"Pointer '{pname}' dereferenced without verifying that malloc() succeeded",
                                line=node.line, column=node.column, category="Memory Safety",
                                suggestion=f"Check 'if ({pname} != NULL)' before dereferencing",
                                explanation="If memory allocation fails and returns NULL, dereferencing causes a crash.",
                                fix_classification="approval_required", confidence="HIGH"
                            ))
                        elif pname in freed:
                            self.issues.append(Issue(
                                code="MEM-007", severity=Severity.CRITICAL,
                                title="Use-after-free",
                                message=f"Dereferencing pointer '{pname}' after memory was freed at line {freed[pname]} (use-after-free)",
                                line=node.line, column=node.column, category="Memory Safety",
                                suggestion=f"Do not dereference '{pname}' after calling free()",
                                explanation="Use-after-free is undefined behavior and corrupts heap data.",
                                fix_classification="manual", confidence="HIGH"
                            ))
                elif isinstance(assign.target, Identifier):
                    tname = assign.target.name
                    if isinstance(assign.value, (NullLiteral, IntLiteral)) and getattr(assign.value, 'value', None) in (0, '0', None):
                        null_ptrs[tname] = node.line
                        if tname in alloc: del alloc[tname]
                    elif isinstance(assign.value, Identifier):
                        src = assign.value.name
                        if src in alloc or src in aliases:
                            aliases.setdefault(src, set()).add(tname)
                        if src in null_ptrs:
                            null_ptrs[tname] = node.line

            # Track free() and use-after-free
            if isinstance(node, ExpressionStmt) and isinstance(node.expression, CallExpr):
                call = node.expression
                if call.name == 'free' and call.arguments:
                    arg = call.arguments[0]
                    # MEM-008: Freeing stack address free(&x) or free(stack_array)
                    if isinstance(arg, UnaryExpr) and arg.operator == '&':
                        target_name = arg.operand.name if isinstance(arg.operand, Identifier) else "expression"
                        self.issues.append(Issue(
                            code="MEM-008", severity=Severity.CRITICAL,
                            title="Freeing non-heap or stack memory",
                            message=f"Freeing address of local/stack variable '&{target_name}' causes abort / memory corruption",
                            line=node.line, column=node.column, category="Memory Safety",
                            suggestion="Only pass pointers returned by dynamic allocators to free()",
                            explanation="Calling free() on stack memory corrupts allocator internal structures (CERT MEM34-C).",
                            fix_classification="manual", confidence="HIGH"
                        ))
                    elif isinstance(arg, Identifier) and arg.name in stack_arrays:
                        self.issues.append(Issue(
                            code="MEM-008", severity=Severity.CRITICAL,
                            title="Freeing non-heap or stack memory",
                            message=f"Freeing stack array '{arg.name}' causes memory corruption / abort",
                            line=node.line, column=node.column, category="Memory Safety",
                            suggestion="Stack arrays are automatically cleaned up when the function returns — do not call free()",
                            explanation="Calling free() on non-dynamically allocated memory is undefined behavior (CERT MEM34-C).",
                            fix_classification="manual", confidence="HIGH"
                        ))
                    var = arg.name if isinstance(arg, Identifier) else None
                    if var and var not in stack_arrays:
                        if var in freed:
                            self.issues.append(Issue(
                                code="MEM-003", severity=Severity.CRITICAL,
                                title="Double-free",
                                message=f"Variable '{var}' freed more than once — double-free vulnerability",
                                line=node.line, column=node.column, category="Memory Safety",
                                suggestion=f"Set '{var} = NULL;' after free() to prevent double-free",
                                explanation="Double-free corrupts the heap allocator — common CVE class.",
                                fix_classification="approval_required", confidence="HIGH"
                            ))
                        else:
                            freed[var] = node.line
                            if var in alloc: del alloc[var]
                            # Mark all aliases as dangling / freed
                            for alias in aliases.get(var, set()):
                                freed[alias] = node.line
                                self.issues.append(Issue(
                                    code="MEM-006", severity=Severity.HIGH,
                                    title="Dangling pointer",
                                    message=f"Pointer '{alias}' becomes a dangling pointer after '{var}' is freed at line {node.line}",
                                    line=node.line, column=node.column, category="Memory Safety",
                                    suggestion=f"Set '{alias} = NULL;' or avoid accessing it after '{var}' is freed",
                                    explanation="Accessing an alias of freed memory is undefined behavior.",
                                    fix_classification="manual", confidence="HIGH"
                                ))
                elif call.name in ('malloc', 'calloc', 'realloc', 'memset'):
                    check_sizeof_ptr(call, node.line, node.column)
                elif call.name != 'free':
                    # Check arguments for use-after-free
                    for arg in call.arguments:
                        if isinstance(arg, Identifier) and arg.name in freed:
                            self.issues.append(Issue(
                                code="MEM-007", severity=Severity.CRITICAL,
                                title="Use-after-free",
                                message=f"Pointer '{arg.name}' is read or passed to '{call.name}()' after memory was freed at line {freed[arg.name]}",
                                line=node.line, column=node.column, category="Memory Safety",
                                suggestion=f"Do not pass or use '{arg.name}' after calling free()",
                                explanation="Reading freed memory exposes stale or reused heap data (use-after-free).",
                                fix_classification="manual", confidence="HIGH"
                            ))

            # Null check in IfStmt
            if isinstance(node, IfStmt):
                self._extract_null_checks(node.condition, null_ok)

            # Return statement
            if isinstance(node, ReturnStmt):
                if isinstance(node.value, Identifier):
                    returned_ptrs.add(node.value.name)
                elif isinstance(node.value, UnaryExpr) and node.value.operator == '&' and isinstance(node.value.operand, Identifier):
                    if node.value.operand.name in local_vars:
                        self.issues.append(Issue(
                            code="PTR-001", severity=Severity.CRITICAL,
                            title="Returning address of local stack variable",
                            message=f"Function '{func.name}' returns address of local stack variable '{node.value.operand.name}' (dangling pointer)",
                            line=node.line, column=node.column, category="Memory Safety",
                            suggestion="Allocate output memory dynamically on heap (malloc) or accept a caller-provided buffer",
                            explanation="Stack memory for automatic local variables is deallocated upon return; returning its address results in an invalid dangling pointer (CWE-562 / CERT DCL30-C).",
                            fix_classification="manual", confidence="HIGH"
                        ))

            # Recurse through children
            for fn in getattr(node, '__dataclass_fields__', {}):
                v = getattr(node, fn, None)
                if isinstance(v, list):
                    for i in v:
                        if isinstance(i, ASTNode): visit_stmt(i)
                elif isinstance(v, ASTNode):
                    visit_stmt(v)

        scan_stmts(func.body.statements if func.body else [])

        # End of function: Check for memory leaks
        for leaked_var, (l_line, l_col) in alloc.items():
            if leaked_var not in returned_ptrs and func.name != 'main_exit_handled':
                self.issues.append(Issue(
                    code="MEM-002", severity=Severity.HIGH,
                    title="Memory leak",
                    message=f"Memory allocated in '{leaked_var}' at line {l_line} is never freed before function exit",
                    line=l_line, column=l_col, category="Memory Safety",
                    suggestion=f"Add 'free({leaked_var});' before returning",
                    explanation="Dynamically allocated memory that is never freed leaks heap memory permanently.",
                    fix_classification="approval_required", confidence="HIGH"
                ))

    def _extract_null_checks(self, cond, null_ok):
        if cond is None: return
        if isinstance(cond, Identifier): null_ok.add(cond.name)
        elif isinstance(cond, BinaryExpr):
            if cond.operator in ('==', '!='):
                if isinstance(cond.left, Identifier): null_ok.add(cond.left.name)
                if isinstance(cond.right, Identifier): null_ok.add(cond.right.name)
            self._extract_null_checks(cond.left, null_ok)
            self._extract_null_checks(cond.right, null_ok)
        elif isinstance(cond, UnaryExpr) and cond.operator == '!':
            if isinstance(cond.operand, Identifier): null_ok.add(cond.operand.name)


# ================================================================ #
#  8. Security Analyzer
# ================================================================ #

class SecurityAnalyzer:
    UNSAFE = {
        'gets':    ('SEC-002', Severity.CRITICAL, "Replace gets() with fgets(buf, sizeof(buf), stdin)"),
        'sprintf': ('SEC-004', Severity.HIGH,     "Replace sprintf() with snprintf() with explicit size"),
        'strcpy':  ('SEC-005', Severity.HIGH,     "Replace strcpy() with strncpy() or strlcpy()"),
        'strcat':  ('SEC-006', Severity.HIGH,     "Replace strcat() with strncat() or strlcat()"),
        'system':  ('SEC-008', Severity.CRITICAL, "Avoid system() — use execv/execve for safer execution"),
    }
    SECRETS = [
        r'(?i)(password|passwd|pwd|secret|api_key|apikey|token|auth)\s*=\s*"[^"]{3,}"',
        r'(?i)(password|passwd)\s*=\s*\'[^\']{3,}\'',
    ]

    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, ast, raw_source: str = "") -> List[Issue]:
        self.issues = []
        if ast: self._scan_ast(ast)
        if raw_source: self._scan_secrets(raw_source)
        return self.issues

    def _scan_ast(self, node):
        if node is None: return
        if isinstance(node, ExpressionStmt) and isinstance(node.expression, CallExpr):
            call = node.expression
            fn = call.name

            # Format string vulnerability
            if fn in ('printf', 'fprintf', 'sprintf', 'snprintf'):
                fi = 1 if fn in ('fprintf', 'snprintf') else 0
                if len(call.arguments) > fi and not isinstance(call.arguments[fi], StringLiteral):
                    self.issues.append(Issue(
                        code="SEC-001", severity=Severity.CRITICAL,
                        title="Format string vulnerability",
                        message=f"'{fn}()' called with non-literal format string",
                        line=node.line, column=node.column, category="Security",
                        suggestion=f'Use: {fn}("%s", variable)',
                        explanation="Attacker-controlled format string can read/write arbitrary memory.",
                        fix_classification="approval_required", confidence="HIGH"
                    ))

            # Unsafe functions
            if fn in self.UNSAFE:
                code, sev, sug = self.UNSAFE[fn]
                dangerous = fn != 'scanf'
                if fn == 'scanf':
                    for arg in call.arguments:
                        if isinstance(arg, StringLiteral) and re.search(r'(?<!\d)%s', arg.value):
                            dangerous = True; break
                if dangerous:
                    self.issues.append(Issue(
                        code=code, severity=sev,
                        title=f"Unsafe function: {fn}()",
                        message=f"Unsafe use of '{fn}()' — potential buffer overflow",
                        line=node.line, column=node.column, category="Security",
                        suggestion=sug,
                        explanation=f"'{fn}()' does not perform bounds checking — classic buffer overflow vector.",
                        fix_classification="approval_required", confidence="HIGH"
                    ))

            # SEC-007: Missing address-of '&' in scanf
            if fn in ('scanf', 'fscanf', 'sscanf'):
                fmt_idx = 1 if fn in ('fscanf', 'sscanf') else 0
                if len(call.arguments) > fmt_idx and isinstance(call.arguments[fmt_idx], StringLiteral):
                    fmt_str = call.arguments[fmt_idx].value
                    specifiers = re.findall(r'%(?:d|i|u|x|X|f|lf|c|ld)', fmt_str)
                    args = call.arguments[fmt_idx + 1:]
                    for spec, arg in zip(specifiers, args):
                        if isinstance(arg, Identifier):
                            self.issues.append(Issue(
                                code="SEC-007", severity=Severity.CRITICAL,
                                title="Missing address-of operator '&' in scanf",
                                message=f"Passing scalar variable '{arg.name}' without '&' to '{fn}()' for '{spec}' (causes crash)",
                                line=node.line, column=node.column, category="Security",
                                suggestion=f"Pass pointer address: '&{arg.name}'",
                                explanation="scanf expects memory address pointers to store inputs; passing raw scalar value causes a crash or arbitrary memory corruption (CERT FIO34-C).",
                                fix_classification="safe", confidence="HIGH", fixable=True
                            ))

            # scanf unbounded %s
            if fn == 'scanf':
                for arg in call.arguments:
                    if isinstance(arg, StringLiteral) and re.search(r'(?<!\d)%s', arg.value):
                        self.issues.append(Issue(
                            code="SEC-003", severity=Severity.HIGH,
                            title="Unbounded scanf %s",
                            message="scanf() with unbounded %s — buffer overflow risk",
                            line=node.line, column=node.column, category="Security",
                            suggestion='Use: scanf("%255s", buf)',
                            explanation="Unbounded %s reads unlimited input — causes stack overflow.",
                            fix_classification="approval_required", confidence="HIGH"
                        ))
                        break

        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._scan_ast(i)
            elif isinstance(v, ASTNode): self._scan_ast(v)

    def _scan_secrets(self, source: str):
        for i, line in enumerate(source.splitlines(), 1):
            for pat in self.SECRETS:
                if re.search(pat, line):
                    self.issues.append(Issue(
                        code="SEC-011", severity=Severity.HIGH,
                        title="Hardcoded credential",
                        message=f"Possible hardcoded credential/secret at line {i}",
                        line=i, column=1, category="Security",
                        suggestion="Use environment variables or a secrets manager",
                        explanation="Hardcoded credentials are exposed in source control and binaries.",
                        fix_classification="manual", confidence="MEDIUM"
                    ))
                    break


# ================================================================ #
#  9. Arithmetic Analyzer
# ================================================================ #

class ArithmeticAnalyzer:
    INT_MAX = 2147483647
    INT_MIN = -2147483648

    def __init__(self):
        self.issues: List[Issue] = []
        self.var_types: Dict[str, str] = {}
        self.current_func_ret_type: str = ""

    def analyze(self, ast) -> List[Issue]:
        self.issues = []
        self.var_types = {}
        self.current_func_ret_type = ""
        if ast: self._walk(ast)
        return self.issues

    def _walk(self, node):
        if node is None: return

        if isinstance(node, FunctionDecl):
            self.current_func_ret_type = node.return_type
            for p in node.params:
                self.var_types[p.name] = p.type_name

        elif isinstance(node, VarDecl):
            self.var_types[node.name] = node.type_name
            # Check for narrowing assignment to char/short
            if node.initializer and isinstance(node.initializer, IntLiteral):
                try:
                    val = int(node.initializer.value)
                    tname = (node.type_name or "").strip().lower()
                    if tname in ("char", "signed char", "int8_t"):
                        if val > 127 or val < -128:
                            self.issues.append(Issue(
                                code="NUM-006", severity=Severity.HIGH,
                                title="Narrowing integer truncation",
                                message=f"Value {val} exceeds 8-bit signed char range [-128, 127] in initialization of '{node.name}'",
                                line=node.line, column=node.column, category="Arithmetic",
                                suggestion="Use 'int' or 'unsigned char' (range: 0..255), or keep value in [-128, 127]",
                                explanation="Assigning a value exceeding target type range leads to lossy truncation and implementation-defined behavior (CWE-197).",
                                fix_classification="safe", confidence="HIGH"
                            ))
                    elif tname in ("unsigned char", "uint8_t") and (val > 255 or val < 0):
                        self.issues.append(Issue(
                            code="NUM-006", severity=Severity.HIGH,
                            title="Narrowing integer truncation",
                            message=f"Value {val} exceeds 8-bit unsigned char range [0, 255] in initialization of '{node.name}'",
                            line=node.line, column=node.column, category="Arithmetic",
                            suggestion="Use larger type 'unsigned int' or clamp within [0, 255]",
                            explanation="Assigning out-of-range integer to unsigned char causes modulo truncation.",
                            fix_classification="safe", confidence="HIGH"
                        ))
                    elif tname in ("short", "short int", "int16_t") and (val > 32767 or val < -32768):
                        self.issues.append(Issue(
                            code="NUM-006", severity=Severity.HIGH,
                            title="Narrowing integer truncation",
                            message=f"Value {val} exceeds 16-bit short range [-32768, 32767] in initialization of '{node.name}'",
                            line=node.line, column=node.column, category="Arithmetic",
                            suggestion="Use 32-bit 'int' or 'int32_t'",
                            explanation="Assigning out-of-range integer to short causes implementation-defined overflow / truncation.",
                            fix_classification="safe", confidence="HIGH"
                        ))
                except (ValueError, TypeError):
                    pass

            # Check for unintended integer division assigned to float/double
            if node.initializer and isinstance(node.initializer, BinaryExpr) and node.initializer.operator == '/':
                tname = (node.type_name or "").strip().lower()
                if "float" in tname or "double" in tname:
                    if self._is_integer_expr(node.initializer.left) and self._is_integer_expr(node.initializer.right):
                        self.issues.append(Issue(
                            code="NUM-008", severity=Severity.MAJOR,
                            title="Unintended integer division assigned to floating-point",
                            message=f"Integer division truncates result to 0 before assignment to floating-point variable '{node.name}'",
                            line=node.line, column=node.column, category="Arithmetic",
                            suggestion="Use floating-point literal (e.g. 1.0f / 2.0f) or explicit cast (float)a / b",
                            explanation="In C, dividing two integers produces an integer; fractional parts are truncated before converting to float (C99 §6.5.5).",
                            fix_classification="safe", confidence="HIGH"
                        ))

        elif isinstance(node, AssignExpr):
            # Check for narrowing assignment to char/short
            target_name = node.target.name if isinstance(node.target, Identifier) else None
            if target_name and target_name in self.var_types:
                tname = self.var_types[target_name].lower()
                if isinstance(node.value, IntLiteral):
                    try:
                        val = int(node.value.value)
                        if tname in ("char", "signed char", "int8_t") and (val > 127 or val < -128):
                            self.issues.append(Issue(
                                code="NUM-006", severity=Severity.HIGH,
                                title="Narrowing integer truncation",
                                message=f"Value {val} exceeds 8-bit signed char range [-128, 127] assigned to '{target_name}'",
                                line=node.line, column=node.column, category="Arithmetic",
                                suggestion="Use 'int' or keep value within [-128, 127]",
                                explanation="Lossy truncation leads to unexpected numeric results (CWE-197).",
                                fix_classification="safe", confidence="HIGH"
                            ))
                    except: pass

                if isinstance(node.value, BinaryExpr) and node.value.operator == '/':
                    if "float" in tname or "double" in tname:
                        if self._is_integer_expr(node.value.left) and self._is_integer_expr(node.value.right):
                            self.issues.append(Issue(
                                code="NUM-008", severity=Severity.MAJOR,
                                title="Unintended integer division assigned to floating-point",
                                message=f"Integer division truncates fraction before assignment to floating-point variable '{target_name}'",
                                line=node.line, column=node.column, category="Arithmetic",
                                suggestion="Use floating-point literal or explicit cast (float) / (double)",
                                explanation="Integer division results in 0 or integer truncation prior to float assignment.",
                                fix_classification="safe", confidence="HIGH"
                            ))

        # Float equality check
        if isinstance(node, BinaryExpr) and node.operator in ('==', '!='):
            if isinstance(node.left, FloatLiteral) or isinstance(node.right, FloatLiteral):
                self.issues.append(Issue(
                    code="NUM-001", severity=Severity.MAJOR,
                    title="Floating-point equality comparison",
                    message="Comparing floats with '==' or '!=' is unreliable due to rounding",
                    line=node.line, column=node.column, category="Arithmetic",
                    suggestion="Use: fabs(a - b) < EPSILON  (e.g. EPSILON = 1e-9)",
                    explanation="Floating-point arithmetic has rounding errors; exact equality rarely holds.",
                    fix_classification="approval_required", confidence="HIGH"
                ))

        # Invalid shift
        if isinstance(node, BinaryExpr) and node.operator in ('<<', '>>'):
            if isinstance(node.right, IntLiteral):
                try:
                    amt = int(node.right.value)
                    if amt < 0 or amt >= 32:
                        self.issues.append(Issue(
                            code="NUM-002", severity=Severity.MAJOR,
                            title="Invalid shift count",
                            message=f"Shift amount {amt} out of valid range [0, 31] for 32-bit int — UB",
                            line=node.line, column=node.column, category="Arithmetic",
                            suggestion="Ensure shift count is in [0, 31] for int, [0, 63] for long",
                            explanation="Shifting by negative or >= type-width is undefined behavior in C.",
                            fix_classification="manual"
                        ))
                except: pass

        # Signed vs Unsigned Comparison Hazard (NUM-005)
        if isinstance(node, BinaryExpr) and node.operator in ('<', '<=', '>', '>=', '==', '!='):
            left_signed, left_unsigned = self._is_signed_or_unsigned(node.left)
            right_signed, right_unsigned = self._is_signed_or_unsigned(node.right)

            # Classic bug: -1 < sizeof(...) or negative literal compared with unsigned
            if (left_signed and right_unsigned) or (left_unsigned and right_signed):
                self.issues.append(Issue(
                    code="NUM-005", severity=Severity.HIGH,
                    title="Signed vs. unsigned comparison hazard",
                    message=f"Comparison '{node.operator}' between signed and unsigned expressions implicitly converts signed operand to unsigned (C99 §6.3.1.8)",
                    line=node.line, column=node.column, category="Arithmetic",
                    suggestion="Use matching signed types or explicit cast, e.g. (int)sizeof(...) or ensure non-negative",
                    explanation="Negative signed values wrap around to huge positive integers when compared with unsigned types (e.g. -1 becomes 4294967295 / SIZE_MAX), reversing comparison outcomes (CERT INT02-C / CWE-195).",
                    fix_classification="approval_required", confidence="HIGH"
                ))

        # Arithmetic Overflow / Underflow Checks (INT_MAX & INT_MIN)
        if isinstance(node, BinaryExpr) and node.operator in ('+', '-', '*'):
            lv, rv = self._cval(node.left), self._cval(node.right)
            # Check constant arithmetic overflow
            if lv is not None and rv is not None:
                calc = None
                if node.operator == '+': calc = lv + rv
                elif node.operator == '-': calc = lv - rv
                elif node.operator == '*': calc = lv * rv

                if calc is not None:
                    if calc > self.INT_MAX:
                        self.issues.append(Issue(
                            code="NUM-003", severity=Severity.HIGH,
                            title="Integer overflow: exceeds INT_MAX",
                            message=f"Constant expression '{lv} {node.operator} {rv}' = {calc} exceeds 32-bit INT_MAX ({self.INT_MAX})",
                            line=node.line, column=node.column, category="Arithmetic",
                            suggestion="Use 'long long' / 'int64_t' or clamp bounds",
                            explanation="Signed integer overflow is undefined behavior in C (C99 §6.5 / CERT INT32-C / CWE-190).",
                            fix_classification="safe", confidence="HIGH"
                        ))
                    elif calc < self.INT_MIN:
                        self.issues.append(Issue(
                            code="NUM-004", severity=Severity.HIGH,
                            title="Integer underflow: below INT_MIN",
                            message=f"Constant expression '{lv} {node.operator} {rv}' = {calc} is below 32-bit INT_MIN ({self.INT_MIN})",
                            line=node.line, column=node.column, category="Arithmetic",
                            suggestion="Use 'long long' or check underflow bounds before subtracting",
                            explanation="Signed integer underflow is undefined behavior in C (C99 §6.5 / CWE-191).",
                            fix_classification="safe", confidence="HIGH"
                        ))

            # Check explicit INT_MAX identifier additions or multiplications
            left_is_intmax = (isinstance(node.left, Identifier) and node.left.name in ("INT_MAX", "2147483647"))
            right_is_intmax = (isinstance(node.right, Identifier) and node.right.name in ("INT_MAX", "2147483647"))
            if (left_is_intmax or right_is_intmax) and node.operator in ('+', '*'):
                self.issues.append(Issue(
                    code="NUM-003", severity=Severity.HIGH,
                    title="Integer overflow on INT_MAX",
                    message="Performing arithmetic addition/multiplication on INT_MAX leads to signed integer overflow",
                    line=node.line, column=node.column, category="Arithmetic",
                    suggestion="Promote expression to 'long long' or perform range check before operating",
                    explanation="Signed integer overflow on INT_MAX is undefined behavior in C (CWE-190).",
                    fix_classification="approval_required", confidence="HIGH"
                ))

        # Check for loop condition with INT_MAX infinite loop hazard
        if isinstance(node, (ForStmt, WhileStmt)):
            cond = node.condition
            if isinstance(cond, BinaryExpr) and cond.operator in ('<=', '<'):
                if (isinstance(cond.right, Identifier) and cond.right.name == "INT_MAX") or \
                   (isinstance(cond.right, IntLiteral) and str(cond.right.value) == "2147483647"):
                    self.issues.append(Issue(
                        code="NUM-003", severity=Severity.HIGH,
                        title="Potential infinite loop from INT_MAX overflow",
                        message="Loop condition tests 'i <= INT_MAX'; incrementing 'i' will overflow and wrap around, causing an infinite loop",
                        line=node.line, column=node.column, category="Arithmetic",
                        suggestion="Use 'i < INT_MAX' or use a 64-bit integer type ('long long') for the loop counter",
                        explanation="When a 32-bit signed loop variable reaches INT_MAX and increments, signed overflow triggers UB or wraps to negative, never terminating.",
                        fix_classification="safe", confidence="HIGH"
                    ))

        # Check direct integer literal exceeding INT_MAX
        if isinstance(node, IntLiteral):
            try:
                raw_str = str(node.value).lower().rstrip('ul')
                val = int(raw_str)
                if val > self.INT_MAX:
                    self.issues.append(Issue(
                        code="NUM-003", severity=Severity.HIGH,
                        title="Integer literal exceeds INT_MAX",
                        message=f"Integer literal {val} exceeds 32-bit INT_MAX ({self.INT_MAX}) without 64-bit suffix",
                        line=node.line, column=node.column, category="Arithmetic",
                        suggestion=f"Append 'LL' or 'ULL' suffix to specify 64-bit integer literal: {val}LL",
                        explanation="Large integer literals without proper suffixes may overflow 32-bit signed integers (C99 §6.4.4.1).",
                        fix_classification="safe", confidence="HIGH"
                    ))
            except: pass

        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._walk(i)
            elif isinstance(v, ASTNode): self._walk(v)

    def _cval(self, e):
        if isinstance(e, IntLiteral):
            try: return int(e.value)
            except: return None
        if isinstance(e, UnaryExpr) and e.operator == '-' and isinstance(e.operand, IntLiteral):
            try: return -int(e.operand.value)
            except: return None
        return None

    def _is_integer_expr(self, e) -> bool:
        if isinstance(e, IntLiteral):
            return True
        if isinstance(e, Identifier):
            t = self.var_types.get(e.name, "").lower()
            return t in ("int", "short", "char", "long", "int32_t", "int64_t", "size_t")
        if isinstance(e, BinaryExpr) and e.operator in ('+', '-', '*', '/', '%'):
            return self._is_integer_expr(e.left) and self._is_integer_expr(e.right)
        return False

    def _is_signed_or_unsigned(self, e) -> Tuple[bool, bool]:
        """Returns (is_signed, is_unsigned)."""
        # sizeof and strlen always return unsigned size_t
        if isinstance(e, SizeofExpr):
            return (False, True)
        if isinstance(e, CallExpr) and e.name in ("sizeof", "strlen"):
            return (False, True)
        # Negative literal is signed
        if isinstance(e, UnaryExpr) and e.operator == '-' and isinstance(e.operand, (IntLiteral, FloatLiteral)):
            return (True, False)
        # Check literals with U suffix
        if isinstance(e, IntLiteral):
            s = str(e.value).upper()
            if 'U' in s: return (False, True)
            try:
                v = int(s.rstrip('L'))
                if v < 0: return (True, False)
            except: pass
            return (True, False) # standard integer literal without U is signed int
        # Check variables
        if isinstance(e, Identifier):
            t = self.var_types.get(e.name, "").lower()
            if "unsigned" in t or "size_t" in t or "uint" in t:
                return (False, True)
            if "int" in t or "short" in t or "char" in t or "long" in t or "ssize_t" in t:
                return (True, False)
        return (False, False)


# ================================================================ #
#  10. Resource Analyzer
# ================================================================ #

class ResourceAnalyzer:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, ast) -> List[Issue]:
        self.issues = []
        if not ast: return self.issues
        if isinstance(ast, Program):
            for decl in ast.declarations:
                if isinstance(decl, FunctionDecl) and decl.body:
                    open_f, closed_f = {}, set()
                    self._scan(decl.body.statements, open_f, closed_f)
        return self.issues

    def _scan(self, stmts, open_f, closed_f):
        for stmt in stmts:
            self._visit(stmt, open_f, closed_f)

    def _visit(self, node, open_f, closed_f):
        if node is None: return

        if isinstance(node, VarDecl) and isinstance(node.initializer, CallExpr):
            if node.initializer.name == 'fopen':
                open_f[node.name] = node.line
                self.issues.append(Issue(
                    code="RES-001", severity=Severity.HIGH,
                    title="Unchecked fopen result",
                    message=f"fopen() result assigned to '{node.name}' without NULL check",
                    line=node.line, column=node.column, category="Resource Handling",
                    suggestion=f"if ({node.name} == NULL) {{ perror(\"fopen\"); return -1; }}",
                    explanation="fopen() returns NULL on failure — unchecked causes undefined behavior.",
                    fix_classification="approval_required", confidence="HIGH"
                ))

        if isinstance(node, ExpressionStmt) and isinstance(node.expression, CallExpr):
            call = node.expression
            if call.name == 'fclose' and call.arguments:
                arg = call.arguments[0]
                if isinstance(arg, Identifier):
                    if arg.name in closed_f:
                        self.issues.append(Issue(
                            code="RES-002", severity=Severity.CRITICAL,
                            title="Double close of file handle",
                            message=f"File handle '{arg.name}' closed more than once — double-close",
                            line=node.line, column=node.column, category="Resource Handling",
                            suggestion=f"Set '{arg.name} = NULL;' after fclose()",
                            explanation="Closing a FILE* twice causes undefined behavior.",
                            fix_classification="approval_required"
                        ))
                    else:
                        closed_f.add(arg.name)
                        if arg.name in open_f: del open_f[arg.name]

        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._visit(i, open_f, closed_f)
            elif isinstance(v, ASTNode): self._visit(v, open_f, closed_f)


# ================================================================ #
#  11. String Safety Analyzer
# ================================================================ #

class StringSafetyAnalyzer:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, ast, raw_source: str = "") -> List[Issue]:
        self.issues = []
        if ast:
            buf_sizes: Dict[str, int] = {}
            prefixes: Dict[str, int] = {}
            self._scan_ast(ast, buf_sizes, prefixes)
        if raw_source:
            self._scan_source(raw_source)
        return self.issues

    def _scan_ast(self, node, buf_sizes: Dict[str, int], prefixes: Dict[str, int]):
        if node is None: return
        if isinstance(node, VarDecl):
            if node.is_array and node.array_size and isinstance(node.array_size, IntLiteral):
                try: buf_sizes[node.name] = int(node.array_size.value)
                except: pass

        if isinstance(node, ExpressionStmt) and isinstance(node.expression, CallExpr):
            call = node.expression
            fn = call.name
            if fn == 'strcpy' and len(call.arguments) >= 2:
                dst, src = call.arguments[0], call.arguments[1]
                if isinstance(dst, Identifier) and isinstance(src, StringLiteral):
                    prefixes[dst.name] = len(src.value)
            if fn in ('strcpy', 'strcat') and len(call.arguments) >= 2:
                dst = call.arguments[0]
                src = call.arguments[1]
                safe = 'strncpy' if fn == 'strcpy' else 'strncat'
                self.issues.append(Issue(
                    code="STR-001", severity=Severity.HIGH,
                    title=f"Unsafe {fn}()",
                    message=f"'{fn}()' has no bounds checking — buffer overflow risk",
                    line=node.line, column=node.column, category="String Safety",
                    suggestion=f"Use {safe}() with explicit size, or strlcpy/strlcat",
                    explanation=f"'{fn}()' copies without checking destination buffer size.",
                    fix_classification="approval_required", confidence="HIGH"
                ))
                # Capacity overflow check (e.g. strcat into greeting)
                if fn == 'strcat' and isinstance(dst, Identifier):
                    dst_name = dst.name
                    if dst_name in buf_sizes:
                        cap = buf_sizes[dst_name]
                        curr_len = prefixes.get(dst_name, 0)
                        src_len = buf_sizes.get(src.name, 0) if isinstance(src, Identifier) else (len(src.value) if isinstance(src, StringLiteral) else 0)
                        if curr_len + src_len >= cap:
                            self.issues.append(Issue(
                                code="STR-005", severity=Severity.CRITICAL,
                                title="Buffer overflow risk in strcat()",
                                message=f"Concatenating '{src.name if isinstance(src, Identifier) else 'string'}' into '{dst_name}[{cap}]' can exceed capacity ({curr_len} + {src_len} >= {cap})",
                                line=node.line, column=node.column, category="String Safety",
                                suggestion=f"Ensure destination buffer size is at least {curr_len + src_len + 1} bytes",
                                explanation="strcat does not verify buffer boundary, leading to stack buffer overflow.",
                                fix_classification="approval_required", confidence="HIGH"
                            ))
            if fn == 'gets':
                self.issues.append(Issue(
                    code="STR-002", severity=Severity.CRITICAL,
                    title="Use of gets() — unconditional overflow",
                    message="'gets()' reads unbounded input — guaranteed buffer overflow vulnerability",
                    line=node.line, column=node.column, category="String Safety",
                    suggestion="Replace with: fgets(buf, sizeof(buf), stdin)",
                    explanation="gets() was removed from C11 — always vulnerable to buffer overflow.",
                    fix_classification="approval_required", confidence="HIGH", fixable=True
                ))
            if fn == 'memcpy' and len(call.arguments) >= 2:
                src = call.arguments[1] if len(call.arguments) > 1 else None
                dst = call.arguments[0]
                if isinstance(src, Identifier) and isinstance(dst, Identifier) and src.name == dst.name:
                    self.issues.append(Issue(
                        code="STR-003", severity=Severity.HIGH,
                        title="Overlapping memcpy",
                        message="memcpy() with overlapping src/dst — undefined behavior",
                        line=node.line, column=node.column, category="String Safety",
                        suggestion="Use memmove() when regions may overlap",
                        explanation="memcpy has UB for overlapping regions (C11 §7.1.4).",
                        fix_classification="approval_required"
                    ))

        # STR-004: Comparing strings using == instead of strcmp
        op = getattr(node, 'operator', '')
        if isinstance(node, BinaryExpr) and op in ('==', '!='):
            if isinstance(node.left, StringLiteral) or isinstance(node.right, StringLiteral):
                self.issues.append(Issue(
                    code="STR-004", severity=Severity.HIGH,
                    title="Comparing strings with == instead of strcmp",
                    message=f"Strings compared using '{op}' compares pointer addresses, not string contents",
                    line=node.line, column=node.column, category="String Safety",
                    suggestion=f"Use strcmp(...) {op} 0 to compare string contents",
                    explanation="In C, string literals and char pointers evaluate to memory addresses. Comparing with == or != tests whether they point to the exact same address, not string contents (CERT STR00-C).",
                    fix_classification="safe", confidence="HIGH", fixable=True
                ))
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode): self._scan_ast(i, buf_sizes, prefixes)
            elif isinstance(v, ASTNode): self._scan_ast(v, buf_sizes, prefixes)

    def _scan_source(self, source: str):
        for i, line in enumerate(source.splitlines(), 1):
            if re.search(r'scanf\s*\([^)]*(?<!\d)%s', line):
                self.issues.append(Issue(
                    code="STR-004", severity=Severity.HIGH,
                    title="Unbounded scanf %s",
                    message=f"scanf with unbounded %%s at line {i}",
                    line=i, column=1, category="String Safety",
                    suggestion='Use: scanf("%255s", buf)',
                    explanation="Unbounded %s reads unlimited input — causes stack overflow.",
                    fix_classification="approval_required", confidence="HIGH"
                ))


# ================================================================ #
#  12. Complexity Estimator
# ================================================================ #

class ComplexityEstimator:
    def __init__(self):
        self.issues: List[Issue] = []

    def analyze(self, ast) -> List[Issue]:
        self.issues = []
        if not ast: return self.issues
        if isinstance(ast, Program):
            for decl in ast.declarations:
                if isinstance(decl, FunctionDecl) and decl.body:
                    self._estimate(decl)
        return self.issues

    def _estimate(self, func: FunctionDecl):
        loop_depth = self._max_loop_depth(func.body, 0)
        is_rec = self._is_recursive(func.body, func.name)

        if is_rec:
            self.issues.append(Issue(
                code="CPX-001", severity=Severity.INFO,
                title="Recursive function",
                message=f"'{func.name}' is recursive — verify termination and complexity",
                line=func.line, column=func.column, category="Complexity",
                suggestion="Ensure base case prevents infinite recursion. Consider memoization for repeated subproblems.",
                explanation="Poorly bounded recursion may be O(2^n) or cause stack overflow.",
                fix_classification="manual", confidence="MEDIUM"
            ))
        elif loop_depth >= 3:
            self.issues.append(Issue(
                code="CPX-002", severity=Severity.MAJOR,
                title="O(n³) complexity estimate",
                message=f"'{func.name}' has {loop_depth} nested loops — estimated O(n³) or worse",
                line=func.line, column=func.column, category="Complexity",
                suggestion="Refactor with hash maps, sorting, or DP",
                explanation="O(n³) is rarely acceptable for n > 500.",
                fix_classification="manual", confidence="MEDIUM"
            ))
        elif loop_depth == 2:
            self.issues.append(Issue(
                code="CPX-003", severity=Severity.INFO,
                title="O(n²) complexity estimate",
                message=f"'{func.name}' has nested loops — estimated O(n²) time complexity",
                line=func.line, column=func.column, category="Complexity",
                suggestion="For large n, consider O(n log n) sort or O(n) hash-based lookup",
                explanation="O(n²) is acceptable for small n but becomes a bottleneck for n > 10,000.",
                fix_classification="manual", confidence="LOW"
            ))

    def _max_loop_depth(self, node, d) -> int:
        if node is None: return d
        LT = (WhileStmt, ForStmt, DoWhileStmt)
        md = d
        if isinstance(node, LT):
            d += 1; md = d
            body = getattr(node, 'body', None)
            if body: md = max(md, self._max_loop_depth(body, d))
        elif isinstance(node, Block):
            for s in node.statements: md = max(md, self._max_loop_depth(s, d))
        elif isinstance(node, IfStmt):
            if node.then_branch: md = max(md, self._max_loop_depth(node.then_branch, d))
            if node.else_branch: md = max(md, self._max_loop_depth(node.else_branch, d))
        return md

    def _is_recursive(self, node, fname) -> bool:
        if node is None: return False
        if isinstance(node, ExpressionStmt) and isinstance(node.expression, CallExpr):
            if node.expression.name == fname: return True
        if isinstance(node, ReturnStmt) and isinstance(node.value, CallExpr):
            if node.value.name == fname: return True
        for fn in getattr(node, '__dataclass_fields__', {}):
            v = getattr(node, fn, None)
            if isinstance(v, list):
                for i in v:
                    if isinstance(i, ASTNode) and self._is_recursive(i, fname): return True
            elif isinstance(v, ASTNode):
                if self._is_recursive(v, fname): return True
        return False


# ================================================================ #
#  13. Program Metrics & Quality Score (6-dimension)
# ================================================================ #

@dataclass
class ProgramMetrics:
    total_lines: int = 0
    blank_lines: int = 0
    comment_lines: int = 0
    code_lines: int = 0
    total_functions: int = 0
    avg_cyclomatic: float = 0.0
    avg_cognitive: float = 0.0
    max_cyclomatic: int = 0
    max_cognitive: int = 0
    health_score: float = 100.0

    # Sub-scores
    correctness_score: float     = 100.0
    memory_score: float          = 100.0
    security_score: float        = 100.0
    performance_score: float     = 100.0
    maintainability_score: float = 100.0
    style_score: float           = 100.0

    # Issue counts
    critical_count: int = 0
    high_count: int     = 0
    major_count: int    = 0
    medium_count: int   = 0
    minor_count: int    = 0
    info_count: int     = 0

    technical_debt_minutes: int = 0


def compute_program_metrics(source_lines: List[str], tokens: List[Token],
                            function_metrics: List[FunctionMetrics],
                            all_issues: List[Issue]) -> ProgramMetrics:
    pm = ProgramMetrics()
    pm.total_lines    = len(source_lines)
    pm.blank_lines    = sum(1 for l in source_lines if l.strip() == '')
    pm.comment_lines  = sum(1 for t in tokens if t.type == TokenType.COMMENT)
    pm.code_lines     = pm.total_lines - pm.blank_lines - pm.comment_lines
    pm.total_functions = len(function_metrics)

    if function_metrics:
        cc  = [m.cyclomatic_complexity for m in function_metrics]
        cog = [m.cognitive_complexity  for m in function_metrics]
        pm.avg_cyclomatic = sum(cc)  / len(cc)
        pm.avg_cognitive  = sum(cog) / len(cog)
        pm.max_cyclomatic = max(cc)
        pm.max_cognitive  = max(cog)

    SEV_PEN = {
        Severity.CRITICAL: (20, 30),
        Severity.HIGH:     (15, 20),
        Severity.MAJOR:    (10, 15),
        Severity.MEDIUM:   (5,  10),
        Severity.MINOR:    (2,   5),
        Severity.INFO:     (0,   2),
    }
    CAT_MAP = {
        "Control Flow":     "correctness",
        "Data Flow":        "correctness",
        "Logic":            "correctness",
        "Safety":           "correctness",
        "Arithmetic":       "correctness",
        "Syntax":           "correctness",
        "Semantic":         "correctness",
        "Memory Safety":    "memory",
        "Security":         "security",
        "Macro Safety":     "security",
        "Performance":      "performance",
        "Optimization":     "performance",
        "Complexity":       "performance",
        "Metrics":          "maintainability",
        "Style":            "style",
        "Resource Handling":"memory",
        "String Safety":    "security",
    }
    sub_pen = {k: 0 for k in ["correctness","memory","security","performance","maintainability","style"]}

    for issue in all_issues:
        sev = issue.severity
        if sev == Severity.CRITICAL:  pm.critical_count += 1
        elif sev == Severity.HIGH:    pm.high_count += 1
        elif sev == Severity.MAJOR:   pm.major_count += 1
        elif sev == Severity.MEDIUM:  pm.medium_count += 1
        elif sev == Severity.MINOR:   pm.minor_count += 1
        elif sev == Severity.INFO:    pm.info_count += 1
        pen, debt = SEV_PEN.get(sev, (0, 0))
        pm.technical_debt_minutes += debt
        sub = CAT_MAP.get(issue.category, "correctness")
        sub_pen[sub] += pen

    pm.correctness_score     = max(0, min(100, 100 - sub_pen["correctness"]))
    pm.memory_score          = max(0, min(100, 100 - sub_pen["memory"]))
    pm.security_score        = max(0, min(100, 100 - sub_pen["security"]))
    pm.performance_score     = max(0, min(100, 100 - sub_pen["performance"]))
    pm.maintainability_score = max(0, min(100, 100 - sub_pen["maintainability"]))
    pm.style_score           = max(0, min(100, 100 - sub_pen["style"]))

    weights = [0.25, 0.20, 0.20, 0.15, 0.12, 0.08]
    scores  = [pm.correctness_score, pm.memory_score, pm.security_score,
               pm.performance_score, pm.maintainability_score, pm.style_score]
    pm.health_score = max(0, min(100, sum(w*s for w,s in zip(weights, scores))))

    return pm
