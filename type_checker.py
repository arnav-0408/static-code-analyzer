"""
Semantic Analyzer / Type Checker.

Walks the AST, builds the symbol table, checks types,
and detects semantic errors (undeclared variables, type mismatches, etc.).

Compiler Concepts: Type Systems, Scope Resolution, Semantic Analysis.
Part of the Static Code Quality Analyzer.
"""

from ast_nodes import *
from symbol_table import SymbolTable, Symbol
from typing import List, Optional, Tuple


# Type compatibility rules (simplified)
NUMERIC_TYPES = {'int', 'float', 'double', 'long', 'short', 'unsigned int',
                 'signed int', 'long int', 'unsigned long', 'char'}
INTEGRAL_TYPES = {'int', 'long', 'short', 'char', 'unsigned int', 'signed int',
                  'long int', 'unsigned long', 'bool'}


def is_numeric(t: str) -> bool:
    return t in NUMERIC_TYPES or t.replace('const ', '') in NUMERIC_TYPES


def is_integral(t: str) -> bool:
    return t in INTEGRAL_TYPES or t.replace('const ', '') in INTEGRAL_TYPES


def types_compatible(t1: str, t2: str) -> bool:
    """Check if two types are assignment-compatible."""
    t1 = t1.replace('const ', '').strip()
    t2 = t2.replace('const ', '').strip()
    if t1 == t2:
        return True
    # Pointers and NULL / void*
    t1_ptr = t1.endswith('*') or 'pointer' in t1
    t2_ptr = t2.endswith('*') or 'pointer' in t2
    if t1_ptr and (t2_ptr or t2 in ('void *', 'void*', 'NULL', 'null', 'int', 'unknown')):
        return True
    if t2_ptr and (t1_ptr or t1 in ('void *', 'void*', 'unknown')):
        return True
    if is_numeric(t1) and is_numeric(t2):
        return True   # implicit numeric conversions
    if t1 == 'bool' and is_numeric(t2):
        return True
    if t2 == 'bool' and is_numeric(t1):
        return True
    return False


class SemanticError:
    """A single semantic error or warning."""
    def __init__(self, message: str, line: int, column: int, severity: str = "error", code: str = "SEM-001"):
        self.message = message
        self.line = line
        self.column = column
        self.severity = severity
        self.code = code

    def __repr__(self):
        return f"[{self.code}][{self.severity.upper()}] L{self.line}:C{self.column}: {self.message}"


class TypeChecker(ASTVisitor):
    """
    Traverses the AST to:
      1. Build the symbol table (declarations and scoping)
      2. Resolve variable references
      3. Check type compatibility
      4. Detect undeclared / duplicate variables
      5. Validate function calls
    """

    def __init__(self, filename: str = "<stdin>", known_macros: Optional[set] = None):
        self.symbol_table = SymbolTable()
        self.errors: List[SemanticError] = []
        self.filename = filename
        self.known_macros: set = known_macros or set()
        self._current_function: Optional[FunctionDecl] = None
        self._current_return_type: str = ""

    def check(self, program: Program) -> Tuple[SymbolTable, List[SemanticError]]:
        """Run semantic analysis on the entire program."""
        self.visit(program)
        return self.symbol_table, self.errors

    def _error(self, msg: str, line: int, col: int, severity: str = "error", code: str = "SEM-001"):
        self.errors.append(SemanticError(msg, line, col, severity, code))

    # ================================================================ #
    #  Visitor methods
    # ================================================================ #

    def visit_Program(self, node: Program):
        for decl in node.declarations:
            self.visit(decl)

    # ---- Declarations ---- #

    def visit_FunctionDecl(self, node: FunctionDecl):
        # Declare the function in current scope
        func_sym = Symbol(
            name=node.name,
            type_name=node.return_type,
            line=node.line,
            column=node.column,
            is_function=True,
            is_initialized=True,
            return_type=node.return_type,
            param_types=[p.type_name for p in node.params]
        )
        existing = self.symbol_table.declare(func_sym)
        if existing and existing.is_function and node.body:
            # Redefinition (not just redeclaration)
            pass  # allow forward declaration + definition

        if node.body is None:
            return  # forward declaration only

        self._current_function = node
        self._current_return_type = node.return_type

        # Enter function scope
        self.symbol_table.enter_scope(f"function:{node.name}")

        # Declare parameters
        for param in node.params:
            p_sym = Symbol(
                name=param.name,
                type_name=param.type_name,
                line=param.line,
                column=param.column,
                is_parameter=True,
                is_initialized=True,  # parameters are initialized by caller
                is_pointer=param.is_pointer,
                is_array=param.is_array
            )
            dup = self.symbol_table.declare(p_sym)
            if dup:
                self._error(f"Duplicate parameter name '{param.name}'", param.line, param.column)

        # Visit body
        self.visit(node.body)

        # Check for missing return in non-void functions
        if node.return_type != 'void':
            if not self._has_return(node.body):
                self._error(
                    f"Function '{node.name}' may not return a value on all paths",
                    node.line, node.column, "warning"
                )

        self.symbol_table.exit_scope()
        self._current_function = None

    def visit_VarDecl(self, node: VarDecl):
        sym = Symbol(
            name=node.name,
            type_name=node.type_name,
            line=node.line,
            column=node.column,
            is_pointer=node.is_pointer,
            is_array=node.is_array,
            is_initialized=node.initializer is not None,
        )
        if node.initializer is not None:
            sym.definition_lines.append(node.line)

        dup = self.symbol_table.declare(sym)
        if dup:
            self._error(
                f"Variable '{node.name}' already declared in this scope (first at line {dup.line})",
                node.line, node.column
            )

        # Check initializer type and visit child expressions
        if node.initializer:
            self.visit(node.initializer)
            init_type = self._infer_type(node.initializer)
            target_type = (node.type_name + '*') if (node.is_pointer or node.is_array) else node.type_name
            if node.is_array and node.type_name == 'char' and (init_type in ('char*', 'char *', 'string', 'const char*', 'const char *')):
                pass
            elif init_type and not types_compatible(target_type, init_type):
                if 'const' in init_type and 'const' not in target_type:
                    self._error(
                        f"Discarding const qualifier: assigning '{init_type}' to non-const '{target_type}'",
                        node.line, node.column, "warning", code="TYP-002"
                    )
                elif target_type.endswith('*') or init_type.endswith('*'):
                    self._error(
                        f"Incompatible pointer types: cannot assign '{init_type}' to '{target_type}'",
                        node.line, node.column, "warning", code="TYP-001"
                    )
                else:
                    self._error(
                        f"Type mismatch: cannot assign '{init_type}' to '{target_type}'",
                        node.line, node.column, "warning", code="SEM-001"
                    )

    # ---- Statements ---- #

    def visit_Block(self, node: Block):
        for stmt in node.statements:
            self.visit(stmt)

    def visit_IfStmt(self, node: IfStmt):
        self.visit(node.condition)
        self.symbol_table.enter_scope("if_then")
        self.visit(node.then_branch)
        self.symbol_table.exit_scope()
        if node.else_branch:
            self.symbol_table.enter_scope("if_else")
            self.visit(node.else_branch)
            self.symbol_table.exit_scope()

    def visit_WhileStmt(self, node: WhileStmt):
        self.visit(node.condition)
        self.symbol_table.enter_scope("while")
        self.visit(node.body)
        self.symbol_table.exit_scope()

    def visit_ForStmt(self, node: ForStmt):
        self.symbol_table.enter_scope("for")
        if node.init:
            self.visit(node.init)
        if node.condition:
            self.visit(node.condition)
        if node.update:
            self.visit(node.update)
        self.visit(node.body)
        self.symbol_table.exit_scope()

    def visit_DoWhileStmt(self, node: DoWhileStmt):
        self.symbol_table.enter_scope("do_while")
        self.visit(node.body)
        self.visit(node.condition)
        self.symbol_table.exit_scope()

    def visit_SwitchStmt(self, node: SwitchStmt):
        self.visit(node.expression)
        for case in node.cases:
            self.symbol_table.enter_scope("case")
            if case.value:
                self.visit(case.value)
            for stmt in case.body:
                self.visit(stmt)
            self.symbol_table.exit_scope()

    def visit_ReturnStmt(self, node: ReturnStmt):
        if node.value:
            self.visit(node.value)
            ret_type = self._infer_type(node.value)
            if self._current_return_type == 'void':
                self._error("Void function should not return a value", node.line, node.column)
            elif ret_type and not types_compatible(self._current_return_type, ret_type):
                self._error(
                    f"Return type mismatch: returning '{ret_type}' from function expecting '{self._current_return_type}'",
                    node.line, node.column, "warning"
                )
        else:
            if self._current_return_type and self._current_return_type != 'void':
                self._error(
                    f"Non-void function should return a value",
                    node.line, node.column, "warning"
                )

    def visit_ExpressionStmt(self, node: ExpressionStmt):
        if node.expression:
            self.visit(node.expression)

    def visit_BreakStmt(self, node: BreakStmt):
        pass

    def visit_ContinueStmt(self, node: ContinueStmt):
        pass

    # ---- Expressions ---- #

    def visit_BinaryExpr(self, node: BinaryExpr):
        self.visit(node.left)
        self.visit(node.right)

    def visit_UnaryExpr(self, node: UnaryExpr):
        self.visit(node.operand)

    def visit_AssignExpr(self, node: AssignExpr):
        self.visit(node.value)
        self.visit(node.target)

        # Mark target as assigned
        if isinstance(node.target, Identifier):
            sym = self.symbol_table.lookup(node.target.name)
            if sym:
                sym.is_assigned = True
                sym.is_initialized = True
                sym.definition_lines.append(node.line)

    def visit_CallExpr(self, node: CallExpr):
        # Look up function
        func_sym = self.symbol_table.lookup(node.name)
        if func_sym is None:
            # Could be a built-in function (printf, scanf, etc.)
            # Don't error on common C standard library functions
            known_builtins = {'printf', 'scanf', 'malloc', 'free', 'calloc',
                              'realloc', 'strlen', 'strcpy', 'strcat', 'strcmp',
                              'memcpy', 'memset', 'exit', 'abs', 'atoi', 'atof',
                              'fopen', 'fclose', 'fprintf', 'fscanf', 'fgets', 'gets',
                              'puts', 'getchar', 'putchar', 'sizeof', 'assert',
                              'sqrt', 'pow', 'sin', 'cos', 'log', 'rand', 'srand',
                              'time', 'clock', 'sleep'}
            if node.name not in known_builtins and node.name not in self.known_macros:
                self._error(f"Undeclared function '{node.name}'", node.line, node.column, "warning")
        else:
            func_sym.is_used = True
            # Check argument count
            if func_sym.param_types and len(node.arguments) != len(func_sym.param_types):
                self._error(
                    f"Function '{node.name}' expects {len(func_sym.param_types)} arguments, "
                    f"got {len(node.arguments)}",
                    node.line, node.column
                )

        for arg in node.arguments:
            self.visit(arg)

    def visit_Identifier(self, node: Identifier):
        sym = self.symbol_table.lookup(node.name)
        if sym is None:
            self._error(f"Undeclared variable '{node.name}'", node.line, node.column)
        else:
            sym.is_used = True

    def visit_ArrayAccess(self, node: ArrayAccess):
        self.visit(node.array)
        self.visit(node.index)

    def visit_TernaryExpr(self, node: TernaryExpr):
        self.visit(node.condition)
        self.visit(node.true_expr)
        self.visit(node.false_expr)

    def visit_CastExpr(self, node: CastExpr):
        self.visit(node.expression)

    def visit_SizeofExpr(self, node: SizeofExpr):
        if node.operand:
            self.visit(node.operand)

    # Literals — no action needed
    def visit_IntLiteral(self, node): pass
    def visit_FloatLiteral(self, node): pass
    def visit_StringLiteral(self, node): pass
    def visit_CharLiteral(self, node): pass
    def visit_BoolLiteral(self, node): pass
    def visit_NullLiteral(self, node): pass

    # ================================================================ #
    #  Type inference (simplified)
    # ================================================================ #

    def _infer_type(self, node: ASTNode) -> Optional[str]:
        """Infer the type of an expression (simplified)."""
        if isinstance(node, IntLiteral):
            return 'int'
        if isinstance(node, FloatLiteral):
            return 'float'
        if isinstance(node, StringLiteral):
            return 'char *'
        if isinstance(node, CharLiteral):
            return 'char'
        if isinstance(node, BoolLiteral):
            return 'bool'
        if isinstance(node, NullLiteral):
            return 'void *'
        if isinstance(node, Identifier):
            sym = self.symbol_table.lookup(node.name)
            return sym.type_name if sym else None
        if isinstance(node, BinaryExpr):
            if node.operator in ('==', '!=', '<', '>', '<=', '>=', '&&', '||'):
                return 'bool'
            lt = self._infer_type(node.left)
            rt = self._infer_type(node.right)
            if lt == 'float' or rt == 'float':
                return 'float'
            if lt == 'double' or rt == 'double':
                return 'double'
            return lt or rt or 'int'
        if isinstance(node, UnaryExpr):
            if node.operator == '!':
                return 'bool'
            return self._infer_type(node.operand)
        if isinstance(node, CallExpr):
            sym = self.symbol_table.lookup(node.name)
            return sym.return_type if sym else None
        if isinstance(node, AssignExpr):
            return self._infer_type(node.target)
        if isinstance(node, CastExpr):
            return node.type_name
        if isinstance(node, TernaryExpr):
            return self._infer_type(node.true_expr)
        if isinstance(node, SizeofExpr):
            return 'int'
        if isinstance(node, ArrayAccess):
            arr_type = self._infer_type(node.array)
            return arr_type  # simplified
        return None

    # ================================================================ #
    #  Helper: check if block always returns
    # ================================================================ #

    def _has_return(self, node: ASTNode) -> bool:
        """Check if a node always returns on all paths."""
        if isinstance(node, ReturnStmt):
            return True
        if isinstance(node, Block):
            for stmt in node.statements:
                if self._has_return(stmt):
                    return True
            return False
        if isinstance(node, IfStmt):
            if node.else_branch:
                return self._has_return(node.then_branch) and self._has_return(node.else_branch)
            return False
        return False
