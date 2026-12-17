"""
Symbol Table implementation with lexical scoping.

Manages variable and function declarations across nested scopes.
Compiler Concepts: Hash Tables, Scope Chains, Lexical Scoping.
Part of the Static Code Quality Analyzer.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict


@dataclass
class Symbol:
    """A single symbol table entry (variable or function)."""
    name: str
    type_name: str              # e.g. "int", "float", "void"
    line: int                   # declaration line
    column: int                 # declaration column
    scope_level: int = 0        # nesting depth (0 = global)
    is_function: bool = False
    is_parameter: bool = False
    is_initialized: bool = False
    is_used: bool = False       # has this symbol been referenced?
    is_pointer: bool = False
    is_array: bool = False
    is_assigned: bool = False   # has been assigned a value after declaration?
    # For functions
    param_types: List[str] = field(default_factory=list)
    return_type: str = ""
    has_return: bool = False    # does the function have a return statement?
    # For data flow
    definition_lines: List[int] = field(default_factory=list)  # lines where this symbol is defined/assigned


class Scope:
    """A single lexical scope containing symbol declarations."""

    def __init__(self, parent: Optional['Scope'] = None, name: str = "global", level: int = 0):
        self.parent = parent
        self.name = name
        self.level = level
        self.symbols: Dict[str, Symbol] = {}
        self.children: List['Scope'] = []

    def declare(self, symbol: Symbol) -> Optional[Symbol]:
        """
        Declare a symbol in this scope.
        Returns the existing symbol if already declared in THIS scope (duplicate),
        otherwise returns None.
        """
        if symbol.name in self.symbols:
            return self.symbols[symbol.name]  # duplicate
        symbol.scope_level = self.level
        self.symbols[symbol.name] = symbol
        return None

    def lookup_local(self, name: str) -> Optional[Symbol]:
        """Look up a symbol in THIS scope only."""
        return self.symbols.get(name)

    def lookup(self, name: str) -> Optional[Symbol]:
        """Look up a symbol in this scope or any enclosing scope."""
        sym = self.symbols.get(name)
        if sym is not None:
            return sym
        if self.parent is not None:
            return self.parent.lookup(name)
        return None


class SymbolTable:
    """
    Manages a stack of scopes for lexical scoping.
    Provides enter_scope / exit_scope for block-structured code.
    """

    def __init__(self):
        self.global_scope = Scope(parent=None, name="global", level=0)
        self.current_scope = self.global_scope
        self.all_scopes: List[Scope] = [self.global_scope]

    def enter_scope(self, name: str = "block"):
        """Push a new scope onto the scope chain."""
        new_scope = Scope(
            parent=self.current_scope,
            name=name,
            level=self.current_scope.level + 1
        )
        self.current_scope.children.append(new_scope)
        self.current_scope = new_scope
        self.all_scopes.append(new_scope)

    def exit_scope(self) -> Scope:
        """Pop the current scope and return it (for analysis)."""
        exited = self.current_scope
        if self.current_scope.parent is not None:
            self.current_scope = self.current_scope.parent
        return exited

    def declare(self, symbol: Symbol) -> Optional[Symbol]:
        """Declare a symbol in the current scope."""
        return self.current_scope.declare(symbol)

    def lookup(self, name: str) -> Optional[Symbol]:
        """Look up a symbol starting from the current scope."""
        return self.current_scope.lookup(name)

    def lookup_local(self, name: str) -> Optional[Symbol]:
        """Look up a symbol in the current scope only."""
        return self.current_scope.lookup_local(name)

    @property
    def scope_level(self) -> int:
        return self.current_scope.level

    def get_all_symbols(self) -> List[Symbol]:
        """Return all symbols from all scopes (for final analysis)."""
        symbols = []
        for scope in self.all_scopes:
            symbols.extend(scope.symbols.values())
        return symbols

    def get_all_functions(self) -> List[Symbol]:
        """Return all function symbols."""
        return [s for s in self.get_all_symbols() if s.is_function]

    def get_all_variables(self) -> List[Symbol]:
        """Return all variable symbols (non-function)."""
        return [s for s in self.get_all_symbols() if not s.is_function]
