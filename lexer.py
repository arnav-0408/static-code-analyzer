"""
Lexical Analyzer (Lexer / Scanner / Tokenizer) for a C language subset.
Converts raw source code into a stream of tokens using finite automata.

Compiler Concepts: Finite Automata, Regular Expressions, Token Recognition.
Part of the Static Code Quality Analyzer.
"""

from tokens import Token, TokenType, KEYWORDS


class LexerError(Exception):
    """Raised for unrecoverable lexer errors."""
    def __init__(self, message, line, column):
        super().__init__(message)
        self.line = line
        self.column = column


class Lexer:
    """
    Scans C source code and produces a list of tokens.
    Tracks line and column numbers for every token.
    """

    def __init__(self, source: str, filename: str = "<stdin>"):
        self.source = source
        self.filename = filename
        self.pos = 0                 # current position in source
        self.line = 1                # current line  (1-indexed)
        self.column = 1              # current column (1-indexed)
        self.tokens: list[Token] = []
        self.errors: list[str] = []
        # Store raw lines for reporting
        self.lines = source.splitlines(keepends=True)

    # ------------------------------------------------------------------ #
    #  Helpers
    # ------------------------------------------------------------------ #

    def _peek(self, offset=0) -> str:
        """Look ahead without consuming."""
        idx = self.pos + offset
        return self.source[idx] if idx < len(self.source) else '\0'

    def _advance(self) -> str:
        """Consume and return current character, updating line/col."""
        ch = self.source[self.pos]
        self.pos += 1
        if ch == '\n':
            self.line += 1
            self.column = 1
        else:
            self.column += 1
        return ch

    def _match(self, expected: str) -> bool:
        """Consume next char if it matches expected."""
        if self.pos < len(self.source) and self.source[self.pos] == expected:
            self._advance()
            return True
        return False

    def _at_end(self) -> bool:
        return self.pos >= len(self.source)

    def _add_token(self, token_type: TokenType, value, start_line, start_col, length=0):
        self.tokens.append(Token(token_type, value, start_line, start_col, length))

    def _error(self, msg: str, line: int, col: int):
        self.errors.append(f"{self.filename}:{line}:{col}: error: {msg}")
        self._add_token(TokenType.ERROR, msg, line, col)

    # ------------------------------------------------------------------ #
    #  Main tokenize loop
    # ------------------------------------------------------------------ #

    def tokenize(self) -> list[Token]:
        """Tokenize the entire source and return the token list."""
        while not self._at_end():
            self._scan_token()
        self._add_token(TokenType.EOF, "", self.line, self.column)
        return self.tokens

    def _scan_token(self):
        start_line = self.line
        start_col = self.column
        ch = self._advance()

        # ---- Whitespace ----
        if ch in ' \t\r\n':
            return  # skip

        # ---- Single-line comment  // ----
        if ch == '/' and self._peek() == '/':
            self._advance()  # consume second /
            comment_text = '//'
            while not self._at_end() and self._peek() != '\n':
                comment_text += self._advance()
            # We keep comments as tokens for analysis (documentation checks)
            self._add_token(TokenType.COMMENT, comment_text, start_line, start_col, len(comment_text))
            return

        # ---- Multi-line comment  /* ... */ ----
        if ch == '/' and self._peek() == '*':
            self._advance()  # consume *
            comment_text = '/*'
            while not self._at_end():
                if self._peek() == '*' and self._peek(1) == '/':
                    comment_text += self._advance()  # *
                    comment_text += self._advance()  # /
                    self._add_token(TokenType.COMMENT, comment_text, start_line, start_col, len(comment_text))
                    return
                comment_text += self._advance()
            self._error("Unterminated multi-line comment", start_line, start_col)
            return

        # ---- Preprocessor directives (#include, #define, ...) ----
        if ch == '#':
            directive = '#'
            while not self._at_end() and self._peek() != '\n':
                directive += self._advance()
            self._add_token(TokenType.PREPROCESSOR, directive, start_line, start_col, len(directive))
            return

        # ---- String literal ----
        if ch == '"':
            self._scan_string(start_line, start_col)
            return

        # ---- Character literal ----
        if ch == '\'':
            self._scan_char(start_line, start_col)
            return

        # ---- Numbers ----
        if ch.isdigit():
            self._scan_number(ch, start_line, start_col)
            return

        # ---- Identifiers and keywords ----
        if ch.isalpha() or ch == '_':
            self._scan_identifier(ch, start_line, start_col)
            return

        # ---- Operators and delimiters ----
        self._scan_operator(ch, start_line, start_col)

    # ------------------------------------------------------------------ #
    #  Scanning helpers
    # ------------------------------------------------------------------ #

    def _scan_string(self, start_line, start_col):
        """Scan a double-quoted string literal."""
        value = ''
        while not self._at_end() and self._peek() != '"':
            if self._peek() == '\n':
                self._error("Unterminated string literal", start_line, start_col)
                return
            if self._peek() == '\\':
                self._advance()  # consume backslash
                if not self._at_end():
                    escaped = self._advance()
                    escape_map = {'n': '\n', 't': '\t', '\\': '\\', '"': '"',
                                  '0': '\0', 'r': '\r', 'a': '\a', 'b': '\b'}
                    value += escape_map.get(escaped, '\\' + escaped)
            else:
                value += self._advance()
        if self._at_end():
            self._error("Unterminated string literal", start_line, start_col)
            return
        self._advance()  # consume closing "
        self._add_token(TokenType.STRING_LITERAL, value, start_line, start_col, len(value) + 2)

    def _scan_char(self, start_line, start_col):
        """Scan a single-quoted character literal."""
        if self._at_end():
            self._error("Unterminated character literal", start_line, start_col)
            return
        if self._peek() == '\\':
            self._advance()  # backslash
            if self._at_end():
                self._error("Unterminated character literal", start_line, start_col)
                return
            escaped = self._advance()
            escape_map = {'n': '\n', 't': '\t', '\\': '\\', '\'': '\'',
                          '0': '\0', 'r': '\r', 'a': '\a', 'b': '\b'}
            value = escape_map.get(escaped, escaped)
        else:
            value = self._advance()
        if not self._match('\''):
            self._error("Unterminated character literal", start_line, start_col)
            return
        self._add_token(TokenType.CHAR_LITERAL, value, start_line, start_col, 3)

    def _scan_number(self, first_digit, start_line, start_col):
        """Scan an integer or floating-point literal."""
        num_str = first_digit
        is_float = False

        # Handle hex (0x...) and octal (0...)
        if first_digit == '0' and not self._at_end() and self._peek() in 'xX':
            num_str += self._advance()  # x
            while not self._at_end() and (self._peek().isdigit() or self._peek() in 'abcdefABCDEF'):
                num_str += self._advance()
            self._add_token(TokenType.INT_LITERAL, int(num_str, 16), start_line, start_col, len(num_str))
            return

        while not self._at_end() and self._peek().isdigit():
            num_str += self._advance()

        # Decimal point
        if not self._at_end() and self._peek() == '.' and self._peek(1).isdigit():
            is_float = True
            num_str += self._advance()  # .
            while not self._at_end() and self._peek().isdigit():
                num_str += self._advance()

        # Exponent
        if not self._at_end() and self._peek() in 'eE':
            is_float = True
            num_str += self._advance()
            if not self._at_end() and self._peek() in '+-':
                num_str += self._advance()
            while not self._at_end() and self._peek().isdigit():
                num_str += self._advance()

        # Suffixes (f, l, u, etc.) – consume but ignore
        if not self._at_end() and self._peek() in 'fFlLuU':
            self._advance()

        if is_float:
            self._add_token(TokenType.FLOAT_LITERAL, float(num_str), start_line, start_col, len(num_str))
        else:
            self._add_token(TokenType.INT_LITERAL, int(num_str), start_line, start_col, len(num_str))

    def _scan_identifier(self, first_char, start_line, start_col):
        """Scan an identifier or keyword."""
        name = first_char
        while not self._at_end() and (self._peek().isalnum() or self._peek() == '_'):
            name += self._advance()

        # Check if it is a keyword
        token_type = KEYWORDS.get(name, TokenType.IDENTIFIER)
        self._add_token(token_type, name, start_line, start_col, len(name))

    def _scan_operator(self, ch, start_line, start_col):
        """Scan operators and delimiter punctuation."""
        # Two-character operators first
        two_char_ops = {
            ('+', '+'): TokenType.INCREMENT,
            ('+', '='): TokenType.PLUS_ASSIGN,
            ('-', '-'): TokenType.DECREMENT,
            ('-', '='): TokenType.MINUS_ASSIGN,
            ('-', '>'): TokenType.ARROW,
            ('*', '='): TokenType.STAR_ASSIGN,
            ('/', '='): TokenType.SLASH_ASSIGN,
            ('%', '='): TokenType.PERCENT_ASSIGN,
            ('=', '='): TokenType.EQUAL,
            ('!', '='): TokenType.NOT_EQUAL,
            ('<', '='): TokenType.LESS_EQUAL,
            ('>', '='): TokenType.GREATER_EQUAL,
            ('<', '<'): TokenType.SHIFT_LEFT,
            ('>', '>'): TokenType.SHIFT_RIGHT,
            ('&', '&'): TokenType.AND,
            ('|', '|'): TokenType.OR,
        }

        next_ch = self._peek()
        if (ch, next_ch) in two_char_ops:
            self._advance()
            token_type = two_char_ops[(ch, next_ch)]
            self._add_token(token_type, ch + next_ch, start_line, start_col, 2)
            return

        # Single-character operators
        single_ops = {
            '+': TokenType.PLUS,
            '-': TokenType.MINUS,
            '*': TokenType.STAR,
            '/': TokenType.SLASH,
            '%': TokenType.PERCENT,
            '=': TokenType.ASSIGN,
            '!': TokenType.NOT,
            '<': TokenType.LESS,
            '>': TokenType.GREATER,
            '&': TokenType.BIT_AND,
            '|': TokenType.BIT_OR,
            '^': TokenType.BIT_XOR,
            '~': TokenType.BIT_NOT,
            '.': TokenType.DOT,
            '?': TokenType.QUESTION,
            '(': TokenType.LPAREN,
            ')': TokenType.RPAREN,
            '{': TokenType.LBRACE,
            '}': TokenType.RBRACE,
            '[': TokenType.LBRACKET,
            ']': TokenType.RBRACKET,
            ';': TokenType.SEMICOLON,
            ',': TokenType.COMMA,
            ':': TokenType.COLON,
        }

        if ch in single_ops:
            self._add_token(single_ops[ch], ch, start_line, start_col, 1)
        else:
            self._error(f"Unexpected character: '{ch}'", start_line, start_col)
