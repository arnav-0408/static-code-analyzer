"""
AST (Abstract Syntax Tree) node definitions for the C language subset.
Each node tracks source location (line, column) for error reporting.
Part of the Static Code Quality Analyzer.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Any


# ============================================================
#  Base Node
# ============================================================

@dataclass
class ASTNode:
    """Base class for all AST nodes."""
    line: int = 0
    column: int = 0


# ============================================================
#  Top-Level
# ============================================================

@dataclass
class Program(ASTNode):
    """Root node containing all top-level declarations."""
    declarations: List[ASTNode] = field(default_factory=list)


# ============================================================
#  Declarations
# ============================================================

@dataclass
class FunctionDecl(ASTNode):
    """Function declaration / definition."""
    return_type: str = ""
    name: str = ""
    params: List['Parameter'] = field(default_factory=list)
    body: Optional['Block'] = None       # None means forward declaration

    @property
    def is_definition(self):
        return self.body is not None


@dataclass
class VarDecl(ASTNode):
    """Variable declaration with optional initializer."""
    type_name: str = ""
    name: str = ""
    initializer: Optional[ASTNode] = None
    is_array: bool = False
    array_size: Optional[ASTNode] = None
    is_pointer: bool = False


@dataclass
class InitializerList(ASTNode):
    """Array initializer list {1, 2, 3}."""
    elements: List[ASTNode] = field(default_factory=list)


@dataclass
class Parameter(ASTNode):
    """Function parameter."""
    type_name: str = ""
    name: str = ""
    is_pointer: bool = False
    is_array: bool = False


# ============================================================
#  Statements
# ============================================================

@dataclass
class Block(ASTNode):
    """Block statement  { ... }."""
    statements: List[ASTNode] = field(default_factory=list)


@dataclass
class IfStmt(ASTNode):
    """if-else statement."""
    condition: Optional[ASTNode] = None
    then_branch: Optional[ASTNode] = None
    else_branch: Optional[ASTNode] = None


@dataclass
class WhileStmt(ASTNode):
    """while loop."""
    condition: Optional[ASTNode] = None
    body: Optional[ASTNode] = None


@dataclass
class ForStmt(ASTNode):
    """for loop."""
    init: Optional[ASTNode] = None
    condition: Optional[ASTNode] = None
    update: Optional[ASTNode] = None
    body: Optional[ASTNode] = None


@dataclass
class DoWhileStmt(ASTNode):
    """do-while loop."""
    body: Optional[ASTNode] = None
    condition: Optional[ASTNode] = None


@dataclass
class SwitchStmt(ASTNode):
    """switch statement."""
    expression: Optional[ASTNode] = None
    cases: List['CaseClause'] = field(default_factory=list)


@dataclass
class CaseClause(ASTNode):
    """A single case or default clause inside a switch."""
    value: Optional[ASTNode] = None          # None for default
    body: List[ASTNode] = field(default_factory=list)
    is_default: bool = False


@dataclass
class ReturnStmt(ASTNode):
    """return statement."""
    value: Optional[ASTNode] = None


@dataclass
class BreakStmt(ASTNode):
    """break statement."""
    pass


@dataclass
class ContinueStmt(ASTNode):
    """continue statement."""
    pass


@dataclass
class ExpressionStmt(ASTNode):
    """An expression used as a statement (e.g., function call)."""
    expression: Optional[ASTNode] = None


# ============================================================
#  Expressions
# ============================================================

@dataclass
class BinaryExpr(ASTNode):
    """Binary operator expression  (left op right)."""
    operator: str = ""
    left: Optional[ASTNode] = None
    right: Optional[ASTNode] = None


@dataclass
class UnaryExpr(ASTNode):
    """Unary operator expression  (op operand  or  operand op)."""
    operator: str = ""
    operand: Optional[ASTNode] = None
    prefix: bool = True      # True = prefix (++x), False = postfix (x++)


@dataclass
class AssignExpr(ASTNode):
    """Assignment expression  (target = value)."""
    target: Optional[ASTNode] = None
    operator: str = "="
    value: Optional[ASTNode] = None


@dataclass
class CallExpr(ASTNode):
    """Function call expression."""
    name: str = ""
    arguments: List[ASTNode] = field(default_factory=list)


@dataclass
class ArrayAccess(ASTNode):
    """Array subscript expression  (array[index])."""
    array: Optional[ASTNode] = None
    index: Optional[ASTNode] = None


@dataclass
class TernaryExpr(ASTNode):
    """Ternary / conditional expression  (cond ? true_expr : false_expr)."""
    condition: Optional[ASTNode] = None
    true_expr: Optional[ASTNode] = None
    false_expr: Optional[ASTNode] = None


@dataclass
class CastExpr(ASTNode):
    """Type cast expression  ((type) expr)."""
    type_name: str = ""
    expression: Optional[ASTNode] = None


@dataclass
class SizeofExpr(ASTNode):
    """sizeof expression."""
    operand: Optional[ASTNode] = None
    type_name: Optional[str] = None    # sizeof(int) vs sizeof(var)


# ============================================================
#  Primary Expressions / Literals
# ============================================================

@dataclass
class Identifier(ASTNode):
    """Variable or function name reference."""
    name: str = ""


@dataclass
class IntLiteral(ASTNode):
    """Integer literal."""
    value: int = 0


@dataclass
class FloatLiteral(ASTNode):
    """Floating-point literal."""
    value: float = 0.0


@dataclass
class StringLiteral(ASTNode):
    """String literal."""
    value: str = ""


@dataclass
class CharLiteral(ASTNode):
    """Character literal."""
    value: str = ""


@dataclass
class BoolLiteral(ASTNode):
    """Boolean literal (true / false)."""
    value: bool = False


@dataclass
class NullLiteral(ASTNode):
    """NULL literal."""
    pass


# ============================================================
#  Visitor base class (for traversals)
# ============================================================

class ASTVisitor:
    """
    Base visitor – subclass and override visit_* methods.
    Falls back to generic_visit if a specific visitor is not defined.
    """

    def visit(self, node: ASTNode):
        if node is None:
            return None
        method_name = f"visit_{type(node).__name__}"
        visitor = getattr(self, method_name, self.generic_visit)
        return visitor(node)

    def generic_visit(self, node: ASTNode):
        """Default: visit all child nodes."""
        for attr_name in vars(node):
            attr = getattr(node, attr_name)
            if isinstance(attr, ASTNode):
                self.visit(attr)
            elif isinstance(attr, list):
                for item in attr:
                    if isinstance(item, ASTNode):
                        self.visit(item)
