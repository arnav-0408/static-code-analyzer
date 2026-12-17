"""
Token types and Token class for the C lexical analyzer.
Part of the Static Code Quality Analyzer.
"""

from enum import Enum, auto
from dataclasses import dataclass
from typing import Any


class TokenType(Enum):
    """All token types for the C language subset."""

    # ---- Literals ----
    INT_LITERAL = auto()
    FLOAT_LITERAL = auto()
    STRING_LITERAL = auto()
    CHAR_LITERAL = auto()

    # ---- Identifier ----
    IDENTIFIER = auto()

    # ---- Keywords ----
    INT = auto()
    FLOAT = auto()
    DOUBLE = auto()
    CHAR = auto()
    VOID = auto()
    BOOL = auto()
    IF = auto()
    ELSE = auto()
    WHILE = auto()
    FOR = auto()
    DO = auto()
    SWITCH = auto()
    CASE = auto()
    DEFAULT = auto()
    RETURN = auto()
    BREAK = auto()
    CONTINUE = auto()
    TRUE = auto()
    FALSE = auto()
    NULL = auto()
    STRUCT = auto()
    CONST = auto()
    SIZEOF = auto()
    TYPEDEF = auto()
    ENUM = auto()
    UNSIGNED = auto()
    SIGNED = auto()
    LONG = auto()
    SHORT = auto()
    STATIC = auto()
    EXTERN = auto()

    # ---- Operators ----
    PLUS = auto()             # +
    MINUS = auto()            # -
    STAR = auto()             # *
    SLASH = auto()            # /
    PERCENT = auto()          # %
    ASSIGN = auto()           # =
    PLUS_ASSIGN = auto()      # +=
    MINUS_ASSIGN = auto()     # -=
    STAR_ASSIGN = auto()      # *=
    SLASH_ASSIGN = auto()     # /=
    PERCENT_ASSIGN = auto()   # %=
    EQUAL = auto()            # ==
    NOT_EQUAL = auto()        # !=
    LESS = auto()             # <
    GREATER = auto()          # >
    LESS_EQUAL = auto()       # <=
    GREATER_EQUAL = auto()    # >=
    AND = auto()              # &&
    OR = auto()               # ||
    NOT = auto()              # !
    BIT_AND = auto()          # &
    BIT_OR = auto()           # |
    BIT_XOR = auto()          # ^
    BIT_NOT = auto()          # ~
    SHIFT_LEFT = auto()       # <<
    SHIFT_RIGHT = auto()      # >>
    INCREMENT = auto()        # ++
    DECREMENT = auto()        # --
    ARROW = auto()            # ->
    DOT = auto()              # .
    QUESTION = auto()         # ?

    # ---- Delimiters ----
    LPAREN = auto()           # (
    RPAREN = auto()           # )
    LBRACE = auto()           # {
    RBRACE = auto()           # }
    LBRACKET = auto()         # [
    RBRACKET = auto()         # ]
    SEMICOLON = auto()        # ;
    COMMA = auto()            # ,
    COLON = auto()            # :

    # ---- Special ----
    EOF = auto()
    ERROR = auto()
    COMMENT = auto()
    PREPROCESSOR = auto()


@dataclass
class Token:
    """Represents a single lexical token with source location."""
    type: TokenType
    value: Any
    line: int
    column: int
    length: int = 0

    def __repr__(self):
        return f"Token({self.type.name}, {self.value!r}, L{self.line}:C{self.column})"


# ---- Keyword Lookup Table ----
KEYWORDS = {
    'int': TokenType.INT,
    'float': TokenType.FLOAT,
    'double': TokenType.DOUBLE,
    'char': TokenType.CHAR,
    'void': TokenType.VOID,
    'bool': TokenType.BOOL,
    '_Bool': TokenType.BOOL,
    'if': TokenType.IF,
    'else': TokenType.ELSE,
    'while': TokenType.WHILE,
    'for': TokenType.FOR,
    'do': TokenType.DO,
    'switch': TokenType.SWITCH,
    'case': TokenType.CASE,
    'default': TokenType.DEFAULT,
    'return': TokenType.RETURN,
    'break': TokenType.BREAK,
    'continue': TokenType.CONTINUE,
    'true': TokenType.TRUE,
    'false': TokenType.FALSE,
    'NULL': TokenType.NULL,
    'struct': TokenType.STRUCT,
    'const': TokenType.CONST,
    'sizeof': TokenType.SIZEOF,
    'typedef': TokenType.TYPEDEF,
    'enum': TokenType.ENUM,
    'unsigned': TokenType.UNSIGNED,
    'signed': TokenType.SIGNED,
    'long': TokenType.LONG,
    'short': TokenType.SHORT,
    'static': TokenType.STATIC,
    'extern': TokenType.EXTERN,
}

# Set of token types that represent type keywords (used by the parser)
TYPE_KEYWORDS = {
    TokenType.INT, TokenType.FLOAT, TokenType.DOUBLE,
    TokenType.CHAR, TokenType.VOID, TokenType.BOOL,
    TokenType.UNSIGNED, TokenType.SIGNED, TokenType.LONG,
    TokenType.SHORT, TokenType.STRUCT, TokenType.ENUM,
    TokenType.CONST, TokenType.STATIC, TokenType.EXTERN,
}
