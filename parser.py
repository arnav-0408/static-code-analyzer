"""
Recursive Descent Parser for a C language subset.

Parses token stream into an Abstract Syntax Tree (AST).
Implements error recovery to report multiple syntax errors.

Compiler Concepts: Context-Free Grammars, Recursive Descent Parsing,
                   Error Recovery (panic mode).
Part of the Static Code Quality Analyzer.

Grammar (simplified EBNF):
    program        → declaration*
    declaration    → function_decl | var_decl_stmt
    function_decl  → type_spec IDENT '(' params? ')' (block | ';')
    var_decl_stmt  → type_spec var_declarator (',' var_declarator)* ';'
    var_declarator → '*'? IDENT ('[' expr ']')? ('=' expr)?
    type_spec      → ('const'|'static'|'extern')? ('unsigned'|'signed')? base_type '*'?
    base_type      → 'int'|'float'|'double'|'char'|'void'|'bool'|'long'|'short'
    params         → param (',' param)*
    param          → type_spec '*'? IDENT ('[' ']')?
    block          → '{' statement* '}'
    statement      → var_decl_stmt | if_stmt | while_stmt | for_stmt |
                     do_while_stmt | switch_stmt | return_stmt |
                     break_stmt | continue_stmt | expr_stmt | block
    if_stmt        → 'if' '(' expr ')' statement ('else' statement)?
    while_stmt     → 'while' '(' expr ')' statement
    for_stmt       → 'for' '(' (var_decl|expr)? ';' expr? ';' expr? ')' statement
    do_while_stmt  → 'do' statement 'while' '(' expr ')' ';'
    switch_stmt    → 'switch' '(' expr ')' '{' case_clause* '}'
    return_stmt    → 'return' expr? ';'
    expr           → assignment
    assignment     → ternary (('='|'+='|'-='|'*='|'/=') assignment)?
    ternary        → logic_or ('?' expr ':' ternary)?
    logic_or       → logic_and ('||' logic_and)*
    logic_and      → equality ('&&' equality)*
    equality       → comparison (('=='|'!=') comparison)*
    comparison     → addition (('<'|'>'|'<='|'>=') addition)*
    addition       → multiplication (('+'|'-') multiplication)*
    multiplication → unary (('*'|'/'|'%') unary)*
    unary          → ('!'|'-'|'++'|'--'|'*'|'&') unary | postfix
    postfix        → primary ('[' expr ']' | '(' args? ')' | '++' | '--')*
    primary        → IDENT | INT | FLOAT | STRING | CHAR | BOOL | NULL |
                     '(' expr ')' | 'sizeof' '(' (type|expr) ')'
"""

from typing import List, Optional, Union
from tokens import Token, TokenType, TYPE_KEYWORDS
from ast_nodes import *


class ParseError(Exception):
    """Raised when the parser encounters a syntax error."""
    def __init__(self, message, token):
        super().__init__(message)
        self.token = token


class ParseErrorItem:
    """Structured parse error with line, column, and message."""
    def __init__(self, message: str, line: int, column: int, filename: str = "<stdin>"):
        self.message = message
        self.line = line
        self.column = column
        self.filename = filename

    def __str__(self):
        return f"{self.filename}:{self.line}:{self.column}: syntax error: {self.message}"

    def __repr__(self):
        return str(self)


class Parser:
    """Recursive descent parser producing an AST from a token stream."""

    def __init__(self, tokens: list[Token], filename: str = "<stdin>"):
        self.tokens = [t for t in tokens if t.type not in (TokenType.COMMENT, TokenType.PREPROCESSOR)]
        self.comments = [t for t in tokens if t.type == TokenType.COMMENT]
        self.all_tokens = tokens
        self.filename = filename
        self.pos = 0
        self.errors: list[ParseErrorItem] = []

    # ------------------------------------------------------------------ #
    #  Token helpers
    # ------------------------------------------------------------------ #

    def _peek(self) -> Token:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return Token(TokenType.EOF, "", 0, 0)

    def _previous(self) -> Token:
        return self.tokens[self.pos - 1] if self.pos > 0 else Token(TokenType.EOF, "", 0, 0)

    def _advance(self) -> Token:
        tok = self._peek()
        if tok.type != TokenType.EOF:
            self.pos += 1
        return tok

    def _check(self, *types: TokenType) -> bool:
        return self._peek().type in types

    def _match(self, *types: TokenType) -> bool:
        if self._check(*types):
            self._advance()
            return True
        return False

    def _expect(self, token_type: TokenType, message: str = "") -> Token:
        if self._check(token_type):
            return self._advance()
        tok = self._peek()
        msg = message or f"Expected {token_type.name}, got {tok.type.name} ('{tok.value}')"
        self._error(msg, tok)
        return tok  # return the wrong token so parsing can attempt to continue

    def _error(self, message: str, token: Token):
        item = ParseErrorItem(message, token.line, token.column, self.filename)
        self.errors.append(item)

    def _synchronize(self):
        """Panic-mode error recovery: skip tokens until a statement boundary."""
        self._advance()
        while not self._check(TokenType.EOF):
            if self._previous().type == TokenType.SEMICOLON:
                return
            if self._check(TokenType.IF, TokenType.WHILE, TokenType.FOR,
                           TokenType.RETURN, TokenType.LBRACE, TokenType.RBRACE):
                return
            if self._is_type_start():
                return
            self._advance()

    # ------------------------------------------------------------------ #
    #  Type specifier helpers
    # ------------------------------------------------------------------ #

    def _is_type_start(self) -> bool:
        """Check if current token could start a type specifier."""
        return self._peek().type in TYPE_KEYWORDS

    def _parse_type_spec(self) -> str:
        """Parse a type specifier and return it as a string."""
        parts = []

        # Optional qualifiers
        while self._check(TokenType.CONST, TokenType.STATIC, TokenType.EXTERN):
            parts.append(self._advance().value)

        # Optional signedness
        if self._check(TokenType.UNSIGNED, TokenType.SIGNED):
            parts.append(self._advance().value)

        # Optional size modifier
        while self._check(TokenType.LONG, TokenType.SHORT):
            parts.append(self._advance().value)

        # Base type
        if self._check(TokenType.INT, TokenType.FLOAT, TokenType.DOUBLE,
                       TokenType.CHAR, TokenType.VOID, TokenType.BOOL,
                       TokenType.STRUCT, TokenType.ENUM):
            parts.append(self._advance().value)
        elif not parts:
            # No type found at all
            tok = self._peek()
            self._error(f"Expected type specifier, got '{tok.value}'", tok)
            parts.append("int")  # assume int for recovery

        # If we only have modifiers like "unsigned" or "long" with no base type,
        # that implies int in C
        base_types = {'int', 'float', 'double', 'char', 'void', 'bool', 'struct', 'enum'}
        if not any(p in base_types for p in parts):
            parts.append('int')

        # Pointer asterisk
        while self._check(TokenType.STAR):
            self._advance()
            parts.append('*')

        return ' '.join(parts)

    # ------------------------------------------------------------------ #
    #  Top level
    # ------------------------------------------------------------------ #

    def parse(self) -> Program:
        """Parse the entire program and return the AST root."""
        program = Program(line=1, column=1, declarations=[])

        while not self._check(TokenType.EOF):
            try:
                decl = self._parse_declaration()
                if decl:
                    if isinstance(decl, list):
                        program.declarations.extend(decl)
                    else:
                        program.declarations.append(decl)
            except ParseError:
                self._synchronize()

        return program

    def _parse_declaration(self) -> Optional[ASTNode]:
        """Parse a top-level declaration (function or variable)."""
        if not self._is_type_start():
            tok = self._peek()
            self._error(f"Expected declaration, got '{tok.value}'", tok)
            raise ParseError("Expected declaration", tok)

        start_tok = self._peek()

        # Save position for backtracking
        save_pos = self.pos
        type_name = self._parse_type_spec()

        # Check for pointer
        is_pointer = type_name.endswith('*')

        if not self._check(TokenType.IDENTIFIER):
            tok = self._peek()
            self._error(f"Expected identifier after type, got '{tok.value}'", tok)
            raise ParseError("Expected identifier", tok)

        name_tok = self._advance()

        # Function declaration?
        if self._check(TokenType.LPAREN):
            return self._parse_function_decl(type_name, name_tok)

        # Otherwise it is a variable declaration
        self.pos = save_pos
        return self._parse_var_decl_stmt()

    # ------------------------------------------------------------------ #
    #  Declarations
    # ------------------------------------------------------------------ #

    def _parse_function_decl(self, return_type: str, name_tok: Token) -> FunctionDecl:
        """Parse function declaration after we have seen type and name."""
        func = FunctionDecl(
            line=name_tok.line,
            column=name_tok.column,
            return_type=return_type,
            name=name_tok.value,
            params=[],
            body=None
        )

        self._expect(TokenType.LPAREN, "Expected '(' after function name")
        func.params = self._parse_param_list()
        self._expect(TokenType.RPAREN, "Expected ')' after parameters")

        if self._check(TokenType.LBRACE):
            func.body = self._parse_block()
        else:
            self._expect(TokenType.SEMICOLON, "Expected ';' or '{' after function declaration")

        return func

    def _parse_param_list(self) -> List[Parameter]:
        """Parse comma-separated parameter list."""
        params = []
        if self._check(TokenType.RPAREN):
            return params
        if self._check(TokenType.VOID) and self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].type == TokenType.RPAREN:
            self._advance()  # consume void
            return params

        params.append(self._parse_parameter())
        while self._match(TokenType.COMMA):
            params.append(self._parse_parameter())
        return params

    def _parse_parameter(self) -> Parameter:
        """Parse a single function parameter."""
        start = self._peek()
        type_name = self._parse_type_spec()

        is_pointer = type_name.endswith('*')
        if is_pointer:
            type_name = type_name.rstrip('* ').strip()

        name = ""
        if self._check(TokenType.IDENTIFIER):
            name = self._advance().value

        is_array = False
        if self._match(TokenType.LBRACKET):
            is_array = True
            if not self._check(TokenType.RBRACKET):
                self._parse_expression()  # consume size if present
            self._expect(TokenType.RBRACKET, "Expected ']'")

        return Parameter(
            line=start.line, column=start.column,
            type_name=type_name, name=name,
            is_pointer=is_pointer, is_array=is_array
        )

    def _parse_var_decl_stmt(self) -> Union[VarDecl, List[VarDecl]]:
        """Parse variable declaration statement(s) ending with ';', supporting multiple declarators."""
        start = self._peek()
        base_type = self._parse_type_spec()
        decls = []

        while True:
            type_name = base_type
            is_pointer = type_name.endswith('*')
            if is_pointer:
                type_name = type_name.rstrip('* ').strip()

            if self._check(TokenType.STAR):
                self._advance()
                is_pointer = True

            name_tok = self._expect(TokenType.IDENTIFIER, "Expected variable name")

            # Array?
            is_array = False
            array_size = None
            if self._match(TokenType.LBRACKET):
                is_array = True
                if not self._check(TokenType.RBRACKET):
                    array_size = self._parse_expression()
                self._expect(TokenType.RBRACKET, "Expected ']'")

            # Initializer?
            initializer = None
            if self._match(TokenType.ASSIGN):
                if self._check(TokenType.LBRACE):
                    brace_tok = self._advance()
                    elements = []
                    while not self._check(TokenType.RBRACE) and not self._check(TokenType.EOF):
                        elements.append(self._parse_expression())
                        if not self._match(TokenType.COMMA):
                            break
                    self._expect(TokenType.RBRACE, "Expected '}' after initializer list")
                    initializer = InitializerList(
                        line=brace_tok.line, column=brace_tok.column,
                        elements=elements
                    )
                else:
                    initializer = self._parse_expression()

            decls.append(VarDecl(
                line=name_tok.line, column=name_tok.column,
                type_name=type_name, name=name_tok.value,
                initializer=initializer,
                is_array=is_array, array_size=array_size,
                is_pointer=is_pointer
            ))

            if not self._match(TokenType.COMMA):
                break

        self._expect(TokenType.SEMICOLON, "Expected ';' after variable declaration")
        return decls if len(decls) > 1 else decls[0]

    # ------------------------------------------------------------------ #
    #  Statements
    # ------------------------------------------------------------------ #

    def _parse_block(self) -> Block:
        """Parse a brace-delimited block."""
        start = self._peek()
        self._expect(TokenType.LBRACE, "Expected '{'")
        stmts = []
        while not self._check(TokenType.RBRACE) and not self._check(TokenType.EOF):
            try:
                stmt = self._parse_statement()
                if stmt:
                    if isinstance(stmt, list):
                        stmts.extend(stmt)
                    else:
                        stmts.append(stmt)
            except ParseError:
                self._synchronize()
        self._expect(TokenType.RBRACE, "Expected '}'")
        return Block(line=start.line, column=start.column, statements=stmts)

    def _parse_statement(self) -> Optional[ASTNode]:
        """Parse a single statement."""
        # Block
        if self._check(TokenType.LBRACE):
            return self._parse_block()

        # If
        if self._check(TokenType.IF):
            return self._parse_if_stmt()

        # While
        if self._check(TokenType.WHILE):
            return self._parse_while_stmt()

        # For
        if self._check(TokenType.FOR):
            return self._parse_for_stmt()

        # Do-while
        if self._check(TokenType.DO):
            return self._parse_do_while_stmt()

        # Switch
        if self._check(TokenType.SWITCH):
            return self._parse_switch_stmt()

        # Return
        if self._check(TokenType.RETURN):
            return self._parse_return_stmt()

        # Break
        if self._match(TokenType.BREAK):
            tok = self._previous()
            self._expect(TokenType.SEMICOLON, "Expected ';' after 'break'")
            return BreakStmt(line=tok.line, column=tok.column)

        # Continue
        if self._match(TokenType.CONTINUE):
            tok = self._previous()
            self._expect(TokenType.SEMICOLON, "Expected ';' after 'continue'")
            return ContinueStmt(line=tok.line, column=tok.column)

        # Variable declaration (starts with a type keyword)
        if self._is_type_start():
            return self._parse_var_decl_stmt()

        # Empty statement (solitary ';', e.g. after 'if (cond);')
        if self._match(TokenType.SEMICOLON):
            tok = self._previous()
            return Block(line=tok.line, column=tok.column, statements=[])

        # Expression statement
        return self._parse_expr_stmt()

    def _parse_if_stmt(self) -> IfStmt:
        start = self._advance()  # consume 'if'
        self._expect(TokenType.LPAREN, "Expected '(' after 'if'")
        condition = self._parse_expression()
        self._expect(TokenType.RPAREN, "Expected ')' after if condition")
        then_branch = self._parse_statement()
        else_branch = None
        if self._match(TokenType.ELSE):
            else_branch = self._parse_statement()
        return IfStmt(line=start.line, column=start.column,
                      condition=condition, then_branch=then_branch, else_branch=else_branch)

    def _parse_while_stmt(self) -> WhileStmt:
        start = self._advance()  # consume 'while'
        self._expect(TokenType.LPAREN, "Expected '(' after 'while'")
        condition = self._parse_expression()
        self._expect(TokenType.RPAREN, "Expected ')' after while condition")
        body = self._parse_statement()
        return WhileStmt(line=start.line, column=start.column, condition=condition, body=body)

    def _parse_for_stmt(self) -> ForStmt:
        start = self._advance()  # consume 'for'
        self._expect(TokenType.LPAREN, "Expected '(' after 'for'")

        # Init
        init = None
        if not self._check(TokenType.SEMICOLON):
            if self._is_type_start():
                init = self._parse_var_decl_stmt_no_semi()
            else:
                init = self._parse_expression()
        self._expect(TokenType.SEMICOLON, "Expected ';' after for initializer")

        # Condition
        condition = None
        if not self._check(TokenType.SEMICOLON):
            condition = self._parse_expression()
        self._expect(TokenType.SEMICOLON, "Expected ';' after for condition")

        # Update
        update = None
        if not self._check(TokenType.RPAREN):
            update = self._parse_expression()
        self._expect(TokenType.RPAREN, "Expected ')' after for clauses")

        body = self._parse_statement()
        return ForStmt(line=start.line, column=start.column,
                       init=init, condition=condition, update=update, body=body)

    def _parse_var_decl_stmt_no_semi(self) -> VarDecl:
        """Parse variable declaration without consuming the semicolon (for 'for' init)."""
        start = self._peek()
        type_name = self._parse_type_spec()
        is_pointer = type_name.endswith('*')
        if is_pointer:
            type_name = type_name.rstrip('* ').strip()
        name_tok = self._expect(TokenType.IDENTIFIER, "Expected variable name")
        initializer = None
        if self._match(TokenType.ASSIGN):
            initializer = self._parse_expression()
        return VarDecl(
            line=name_tok.line, column=name_tok.column,
            type_name=type_name, name=name_tok.value,
            initializer=initializer, is_pointer=is_pointer
        )

    def _parse_do_while_stmt(self) -> DoWhileStmt:
        start = self._advance()  # consume 'do'
        body = self._parse_statement()
        self._expect(TokenType.WHILE, "Expected 'while' after 'do' body")
        self._expect(TokenType.LPAREN, "Expected '(' after 'while'")
        condition = self._parse_expression()
        self._expect(TokenType.RPAREN, "Expected ')' after do-while condition")
        self._expect(TokenType.SEMICOLON, "Expected ';' after do-while")
        return DoWhileStmt(line=start.line, column=start.column, body=body, condition=condition)

    def _parse_switch_stmt(self) -> SwitchStmt:
        start = self._advance()  # consume 'switch'
        self._expect(TokenType.LPAREN, "Expected '(' after 'switch'")
        expr = self._parse_expression()
        self._expect(TokenType.RPAREN, "Expected ')' after switch expression")
        self._expect(TokenType.LBRACE, "Expected '{' for switch body")

        cases = []
        while not self._check(TokenType.RBRACE) and not self._check(TokenType.EOF):
            if self._check(TokenType.CASE):
                case_tok = self._advance()
                value = self._parse_expression()
                self._expect(TokenType.COLON, "Expected ':' after case value")
                body = []
                while not self._check(TokenType.CASE, TokenType.DEFAULT,
                                      TokenType.RBRACE, TokenType.EOF):
                    stmt = self._parse_statement()
                    if stmt:
                        body.append(stmt)
                cases.append(CaseClause(line=case_tok.line, column=case_tok.column,
                                        value=value, body=body, is_default=False))
            elif self._check(TokenType.DEFAULT):
                def_tok = self._advance()
                self._expect(TokenType.COLON, "Expected ':' after 'default'")
                body = []
                while not self._check(TokenType.CASE, TokenType.DEFAULT,
                                      TokenType.RBRACE, TokenType.EOF):
                    stmt = self._parse_statement()
                    if stmt:
                        body.append(stmt)
                cases.append(CaseClause(line=def_tok.line, column=def_tok.column,
                                        value=None, body=body, is_default=True))
            else:
                self._error("Expected 'case' or 'default' in switch", self._peek())
                self._advance()

        self._expect(TokenType.RBRACE, "Expected '}' after switch body")
        return SwitchStmt(line=start.line, column=start.column, expression=expr, cases=cases)

    def _parse_return_stmt(self) -> ReturnStmt:
        start = self._advance()  # consume 'return'
        value = None
        if not self._check(TokenType.SEMICOLON):
            value = self._parse_expression()
        self._expect(TokenType.SEMICOLON, "Expected ';' after return")
        return ReturnStmt(line=start.line, column=start.column, value=value)

    def _parse_expr_stmt(self) -> ExpressionStmt:
        start = self._peek()
        expr = self._parse_expression()
        self._expect(TokenType.SEMICOLON, "Expected ';' after expression")
        return ExpressionStmt(line=start.line, column=start.column, expression=expr)

    # ------------------------------------------------------------------ #
    #  Expressions (precedence climbing)
    # ------------------------------------------------------------------ #

    def _parse_expression(self) -> ASTNode:
        return self._parse_assignment()

    def _parse_assignment(self) -> ASTNode:
        left = self._parse_ternary()

        if self._check(TokenType.ASSIGN, TokenType.PLUS_ASSIGN, TokenType.MINUS_ASSIGN,
                       TokenType.STAR_ASSIGN, TokenType.SLASH_ASSIGN, TokenType.PERCENT_ASSIGN):
            op_tok = self._advance()
            right = self._parse_assignment()  # right-associative
            return AssignExpr(line=op_tok.line, column=op_tok.column,
                              target=left, operator=op_tok.value, value=right)
        return left

    def _parse_ternary(self) -> ASTNode:
        expr = self._parse_logic_or()
        if self._match(TokenType.QUESTION):
            true_expr = self._parse_expression()
            self._expect(TokenType.COLON, "Expected ':' in ternary expression")
            false_expr = self._parse_ternary()
            return TernaryExpr(line=expr.line, column=expr.column,
                               condition=expr, true_expr=true_expr, false_expr=false_expr)
        return expr

    def _parse_logic_or(self) -> ASTNode:
        left = self._parse_logic_and()
        while self._match(TokenType.OR):
            op = self._previous()
            right = self._parse_logic_and()
            left = BinaryExpr(line=op.line, column=op.column, operator='||', left=left, right=right)
        return left

    def _parse_logic_and(self) -> ASTNode:
        left = self._parse_equality()
        while self._match(TokenType.AND):
            op = self._previous()
            right = self._parse_equality()
            left = BinaryExpr(line=op.line, column=op.column, operator='&&', left=left, right=right)
        return left

    def _parse_equality(self) -> ASTNode:
        left = self._parse_comparison()
        while self._check(TokenType.EQUAL, TokenType.NOT_EQUAL):
            op = self._advance()
            right = self._parse_comparison()
            left = BinaryExpr(line=op.line, column=op.column, operator=op.value, left=left, right=right)
        return left

    def _parse_comparison(self) -> ASTNode:
        left = self._parse_addition()
        while self._check(TokenType.LESS, TokenType.GREATER,
                          TokenType.LESS_EQUAL, TokenType.GREATER_EQUAL):
            op = self._advance()
            right = self._parse_addition()
            left = BinaryExpr(line=op.line, column=op.column, operator=op.value, left=left, right=right)
        return left

    def _parse_addition(self) -> ASTNode:
        left = self._parse_multiplication()
        while self._check(TokenType.PLUS, TokenType.MINUS):
            op = self._advance()
            right = self._parse_multiplication()
            left = BinaryExpr(line=op.line, column=op.column, operator=op.value, left=left, right=right)
        return left

    def _parse_multiplication(self) -> ASTNode:
        left = self._parse_unary()
        while self._check(TokenType.STAR, TokenType.SLASH, TokenType.PERCENT):
            op = self._advance()
            right = self._parse_unary()
            left = BinaryExpr(line=op.line, column=op.column, operator=op.value, left=left, right=right)
        return left

    def _parse_unary(self) -> ASTNode:
        # Prefix unary operators
        if self._check(TokenType.NOT, TokenType.MINUS, TokenType.BIT_NOT):
            op = self._advance()
            operand = self._parse_unary()
            return UnaryExpr(line=op.line, column=op.column,
                             operator=op.value, operand=operand, prefix=True)

        if self._check(TokenType.INCREMENT, TokenType.DECREMENT):
            op = self._advance()
            operand = self._parse_unary()
            return UnaryExpr(line=op.line, column=op.column,
                             operator=op.value, operand=operand, prefix=True)

        # Address-of and dereference
        if self._check(TokenType.BIT_AND, TokenType.STAR):
            # Only treat as unary if followed by identifier or '('
            if self._peek().type == TokenType.STAR:
                op = self._advance()
                operand = self._parse_unary()
                return UnaryExpr(line=op.line, column=op.column,
                                 operator='*', operand=operand, prefix=True)
            elif self._peek().type == TokenType.BIT_AND:
                op = self._advance()
                operand = self._parse_unary()
                return UnaryExpr(line=op.line, column=op.column,
                                 operator='&', operand=operand, prefix=True)

        return self._parse_postfix()

    def _parse_postfix(self) -> ASTNode:
        expr = self._parse_primary()

        while True:
            if self._match(TokenType.LBRACKET):
                index = self._parse_expression()
                self._expect(TokenType.RBRACKET, "Expected ']'")
                expr = ArrayAccess(line=expr.line, column=expr.column,
                                   array=expr, index=index)
            elif self._check(TokenType.LPAREN) and isinstance(expr, Identifier):
                self._advance()  # consume (
                args = []
                if not self._check(TokenType.RPAREN):
                    args.append(self._parse_expression())
                    while self._match(TokenType.COMMA):
                        args.append(self._parse_expression())
                self._expect(TokenType.RPAREN, "Expected ')' after arguments")
                expr = CallExpr(line=expr.line, column=expr.column,
                                name=expr.name, arguments=args)
            elif self._check(TokenType.INCREMENT, TokenType.DECREMENT):
                op = self._advance()
                expr = UnaryExpr(line=op.line, column=op.column,
                                 operator=op.value, operand=expr, prefix=False)
            elif self._match(TokenType.DOT):
                member = self._expect(TokenType.IDENTIFIER, "Expected member name after '.'")
                expr = BinaryExpr(line=expr.line, column=expr.column,
                                  operator='.', left=expr,
                                  right=Identifier(line=member.line, column=member.column, name=member.value))
            elif self._match(TokenType.ARROW):
                member = self._expect(TokenType.IDENTIFIER, "Expected member name after '->'")
                expr = BinaryExpr(line=expr.line, column=expr.column,
                                  operator='->', left=expr,
                                  right=Identifier(line=member.line, column=member.column, name=member.value))
            else:
                break

        return expr

    def _parse_primary(self) -> ASTNode:
        tok = self._peek()

        # Integer literal
        if self._match(TokenType.INT_LITERAL):
            return IntLiteral(line=tok.line, column=tok.column, value=tok.value)

        # Float literal
        if self._match(TokenType.FLOAT_LITERAL):
            return FloatLiteral(line=tok.line, column=tok.column, value=tok.value)

        # String literal
        if self._match(TokenType.STRING_LITERAL):
            return StringLiteral(line=tok.line, column=tok.column, value=tok.value)

        # Char literal
        if self._match(TokenType.CHAR_LITERAL):
            return CharLiteral(line=tok.line, column=tok.column, value=tok.value)

        # Boolean literals
        if self._match(TokenType.TRUE):
            return BoolLiteral(line=tok.line, column=tok.column, value=True)
        if self._match(TokenType.FALSE):
            return BoolLiteral(line=tok.line, column=tok.column, value=False)

        # NULL
        if self._match(TokenType.NULL):
            return NullLiteral(line=tok.line, column=tok.column)

        # sizeof
        if self._match(TokenType.SIZEOF):
            self._expect(TokenType.LPAREN, "Expected '(' after sizeof")
            if self._is_type_start():
                type_name = self._parse_type_spec()
                self._expect(TokenType.RPAREN, "Expected ')' after sizeof type")
                return SizeofExpr(line=tok.line, column=tok.column, type_name=type_name)
            else:
                operand = self._parse_expression()
                self._expect(TokenType.RPAREN, "Expected ')' after sizeof expression")
                return SizeofExpr(line=tok.line, column=tok.column, operand=operand)

        # Identifier
        if self._match(TokenType.IDENTIFIER):
            return Identifier(line=tok.line, column=tok.column, name=tok.value)

        # Parenthesized expression or cast
        if self._match(TokenType.LPAREN):
            # Try cast: (type) expr
            if self._is_type_start():
                save = self.pos
                try:
                    type_name = self._parse_type_spec()
                    if self._match(TokenType.RPAREN):
                        operand = self._parse_unary()
                        return CastExpr(line=tok.line, column=tok.column,
                                        type_name=type_name, expression=operand)
                except Exception:
                    pass
                self.pos = save  # backtrack

            expr = self._parse_expression()
            self._expect(TokenType.RPAREN, "Expected ')'")
            return expr

        # If nothing matched
        self._error(f"Unexpected token: '{tok.value}'", tok)
        raise ParseError(f"Unexpected token: '{tok.value}'", tok)
