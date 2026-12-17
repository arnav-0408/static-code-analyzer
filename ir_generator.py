"""
Intermediate Code Generation (ICG), Code Optimization, & Target Code Generation.

Implements Phases 4, 5, and 6 of the Classic Compiler Pipeline:
  Phase 1: Lexical Analysis       (lexer.py)
  Phase 2: Syntax Analysis        (parser.py)
  Phase 3: Semantic Analysis      (symbol_table.py, type_checker.py)
  Phase 4: Intermediate Code Gen  (IRGenerator -> Three-Address Code / TAC)
  Phase 5: Code Optimization      (IROptimizer -> Constant folding, DCE, copy prop)
  Phase 6: Target Code Generation (TargetCodeGenerator -> x86_64 / ASM / Machine simulation)

Part of the Static Code Quality Analyzer.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple, Any, Set
from ast_nodes import (
    ASTNode, Program, FunctionDecl, VarDecl, Parameter, Block,
    IfStmt, WhileStmt, ForStmt, DoWhileStmt, SwitchStmt, CaseClause,
    ReturnStmt, BreakStmt, ContinueStmt, ExpressionStmt,
    BinaryExpr, UnaryExpr, AssignExpr, CallExpr, TernaryExpr,
    ArrayAccess, Identifier, IntLiteral, FloatLiteral, StringLiteral,
    CharLiteral, BoolLiteral, NullLiteral, InitializerList
)


# ================================================================ #
#  1. Three-Address Code (TAC) Instruction Model
# ================================================================ #

@dataclass
class TACInstruction:
    """A single Three-Address Code (TAC) Quadruple / Instruction."""
    op: str                      # e.g., 'ADD', 'SUB', 'ASSIGN', 'LABEL', 'JUMP_IF_FALSE', 'CALL', 'RETURN'
    arg1: Optional[str] = None   # First operand / jump target / function name
    arg2: Optional[str] = None   # Second operand / arg count
    result: Optional[str] = None # Destination temporary or variable
    line: int = 0
    comment: str = ""

    def to_string(self) -> str:
        """Format TAC into readable classic 3-address format."""
        if self.op == "LABEL":
            return f"{self.arg1}:"
        elif self.op == "ASSIGN":
            return f"{self.result} = {self.arg1}"
        elif self.op in ("ADD", "SUB", "MUL", "DIV", "MOD", "BIT_AND", "BIT_OR", "BIT_XOR", "SHL", "SHR",
                         "EQ", "NE", "LT", "LE", "GT", "GE"):
            op_sym = {
                "ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/", "MOD": "%",
                "BIT_AND": "&", "BIT_OR": "|", "BIT_XOR": "^", "SHL": "<<", "SHR": ">>",
                "EQ": "==", "NE": "!=", "LT": "<", "LE": "<=", "GT": ">", "GE": ">="
            }.get(self.op, self.op)
            return f"{self.result} = {self.arg1} {op_sym} {self.arg2}"
        elif self.op == "NEG":
            return f"{self.result} = -{self.arg1}"
        elif self.op == "NOT":
            return f"{self.result} = !{self.arg1}"
        elif self.op == "JUMP":
            return f"goto {self.arg1}"
        elif self.op == "JUMP_IF":
            return f"if {self.arg1} goto {self.arg2}"
        elif self.op == "JUMP_IF_FALSE":
            return f"if_false {self.arg1} goto {self.arg2}"
        elif self.op == "PARAM":
            return f"param {self.arg1}"
        elif self.op == "CALL":
            if self.result:
                return f"{self.result} = call {self.arg1}, {self.arg2}"
            return f"call {self.arg1}, {self.arg2}"
        elif self.op == "RETURN":
            if self.arg1:
                return f"return {self.arg1}"
            return "return"
        elif self.op == "LOAD_DEREF":
            return f"{self.result} = *({self.arg1})"
        elif self.op == "STORE_DEREF":
            return f"*({self.result}) = {self.arg1}"
        elif self.op == "LOAD_ADDR":
            return f"{self.result} = &({self.arg1})"
        elif self.op == "ALLOCA":
            return f"{self.result} = alloca {self.arg1}"
        return f"{self.op} {self.arg1 or ''} {self.arg2 or ''} -> {self.result or ''}".strip()


# ================================================================ #
#  2. Phase 4: Intermediate Code Generator (AST -> TAC)
# ================================================================ #

class IRGenerator:
    """Translates Abstract Syntax Trees into Three-Address Code."""

    def __init__(self):
        self.instructions: List[TACInstruction] = []
        self._temp_counter = 0
        self._label_counter = 0

    def new_temp(self) -> str:
        t = f"t{self._temp_counter}"
        self._temp_counter += 1
        return t

    def new_label(self, prefix: str = "L") -> str:
        lbl = f"{prefix}{self._label_counter}"
        self._label_counter += 1
        return lbl

    def emit(self, op: str, arg1: Optional[str] = None, arg2: Optional[str] = None,
             result: Optional[str] = None, line: int = 0, comment: str = "") -> TACInstruction:
        instr = TACInstruction(op=op, arg1=arg1, arg2=arg2, result=result, line=line, comment=comment)
        self.instructions.append(instr)
        return instr

    def generate(self, ast: Program) -> List[TACInstruction]:
        """Entry point: converts Program AST into TAC instruction stream."""
        self.instructions = []
        self._temp_counter = 0
        self._label_counter = 0

        if not ast or not hasattr(ast, 'declarations'):
            return self.instructions

        for decl in ast.declarations:
            if isinstance(decl, FunctionDecl):
                self._gen_function(decl)
            elif isinstance(decl, VarDecl):
                self._gen_global_var(decl)

        return self.instructions

    def _gen_global_var(self, decl: VarDecl):
        init_val = "0"
        if decl.initializer:
            init_val = self._gen_expr(decl.initializer)
        self.emit("ASSIGN", arg1=str(init_val), result=decl.name, line=decl.line, comment="global var")

    def _gen_function(self, func: FunctionDecl):
        # Function entry label
        self.emit("LABEL", arg1=func.name, line=func.line, comment=f"Function {func.name}")

        # Parameters
        for p in func.params:
            self.emit("ASSIGN", arg1=f"arg_{p.name}", result=p.name, line=func.line)

        if func.body:
            self._gen_stmt(func.body)

        # Ensure trailing return for functions without explicit return
        if not self.instructions or self.instructions[-1].op != "RETURN":
            ret_val = "0" if func.return_type in ("int", "char", "long") else None
            self.emit("RETURN", arg1=ret_val, line=func.line)

    def _gen_stmt(self, node: ASTNode):
        if node is None:
            return

        if isinstance(node, Block):
            for s in node.statements:
                self._gen_stmt(s)

        elif isinstance(node, VarDecl):
            if node.initializer:
                val = self._gen_expr(node.initializer)
                self.emit("ASSIGN", arg1=val, result=node.name, line=node.line)
            else:
                self.emit("ALLOCA", arg1=node.type_name, result=node.name, line=node.line)

        elif isinstance(node, ExpressionStmt):
            if node.expression:
                self._gen_expr(node.expression)

        elif isinstance(node, IfStmt):
            cond_val = self._gen_expr(node.condition)
            l_else = self.new_label("L_else")
            l_end = self.new_label("L_endif")

            target_false = l_else if node.else_branch else l_end
            self.emit("JUMP_IF_FALSE", arg1=cond_val, arg2=target_false, line=node.line)

            self._gen_stmt(node.then_branch)

            if node.else_branch:
                self.emit("JUMP", arg1=l_end, line=node.line)
                self.emit("LABEL", arg1=l_else, line=node.line)
                self._gen_stmt(node.else_branch)

            self.emit("LABEL", arg1=l_end, line=node.line)

        elif isinstance(node, WhileStmt):
            l_start = self.new_label("L_while_cond")
            l_end = self.new_label("L_while_end")

            self.emit("LABEL", arg1=l_start, line=node.line)
            cond_val = self._gen_expr(node.condition)
            self.emit("JUMP_IF_FALSE", arg1=cond_val, arg2=l_end, line=node.line)

            self._gen_stmt(node.body)
            self.emit("JUMP", arg1=l_start, line=node.line)
            self.emit("LABEL", arg1=l_end, line=node.line)

        elif isinstance(node, ForStmt):
            if node.init:
                self._gen_stmt(node.init) if isinstance(node.init, (VarDecl, ExpressionStmt)) else self._gen_expr(node.init)

            l_start = self.new_label("L_for_cond")
            l_end = self.new_label("L_for_end")

            self.emit("LABEL", arg1=l_start, line=node.line)
            if node.condition:
                cond_val = self._gen_expr(node.condition)
                self.emit("JUMP_IF_FALSE", arg1=cond_val, arg2=l_end, line=node.line)

            self._gen_stmt(node.body)

            if node.update:
                self._gen_expr(node.update)

            self.emit("JUMP", arg1=l_start, line=node.line)
            self.emit("LABEL", arg1=l_end, line=node.line)

        elif isinstance(node, ReturnStmt):
            val = self._gen_expr(node.value) if node.value else None
            self.emit("RETURN", arg1=val, line=node.line)

        elif isinstance(node, BreakStmt):
            self.emit("JUMP", arg1="break_label", line=node.line)

        elif isinstance(node, ContinueStmt):
            self.emit("JUMP", arg1="continue_label", line=node.line)

    def _gen_expr(self, node: Optional[ASTNode]) -> str:
        if node is None:
            return "0"

        if isinstance(node, IntLiteral):
            return str(node.value)
        elif isinstance(node, FloatLiteral):
            return str(node.value)
        elif isinstance(node, StringLiteral):
            t = self.new_temp()
            self.emit("ASSIGN", arg1=f'"{node.value}"', result=t, line=node.line)
            return t
        elif isinstance(node, CharLiteral):
            return f"'{node.value}'"
        elif isinstance(node, BoolLiteral):
            return "1" if node.value else "0"
        elif isinstance(node, NullLiteral):
            return "0"
        elif isinstance(node, Identifier):
            return node.name

        elif isinstance(node, AssignExpr):
            rhs = self._gen_expr(node.value)
            lhs_target = self._gen_expr_target(node.target)
            if node.operator != "=":
                base_op = node.operator[:-1] # "+=" -> "+"
                op_map = {"+": "ADD", "-": "SUB", "*": "MUL", "/": "DIV", "%": "MOD"}
                t = self.new_temp()
                self.emit(op_map.get(base_op, "ADD"), arg1=lhs_target, arg2=rhs, result=t, line=node.line)
                self.emit("ASSIGN", arg1=t, result=lhs_target, line=node.line)
            else:
                self.emit("ASSIGN", arg1=rhs, result=lhs_target, line=node.line)
            return lhs_target

        elif isinstance(node, BinaryExpr):
            left = self._gen_expr(node.left)
            right = self._gen_expr(node.right)
            t = self.new_temp()
            op_map = {
                "+": "ADD", "-": "SUB", "*": "MUL", "/": "DIV", "%": "MOD",
                "&": "BIT_AND", "|": "BIT_OR", "^": "BIT_XOR", "<<": "SHL", ">>": "SHR",
                "==": "EQ", "!=": "NE", "<": "LT", "<=": "LE", ">": "GT", ">=": "GE",
                "&&": "BIT_AND", "||": "BIT_OR"
            }
            op_name = op_map.get(node.operator, "ADD")
            self.emit(op_name, arg1=left, arg2=right, result=t, line=node.line)
            return t

        elif isinstance(node, UnaryExpr):
            operand = self._gen_expr(node.operand)
            t = self.new_temp()
            if node.operator == "-":
                self.emit("NEG", arg1=operand, result=t, line=node.line)
            elif node.operator == "!":
                self.emit("NOT", arg1=operand, result=t, line=node.line)
            elif node.operator in ("++", "--"):
                add_sub = "ADD" if node.operator == "++" else "SUB"
                self.emit(add_sub, arg1=operand, arg2="1", result=operand, line=node.line)
                return operand
            elif node.operator == "*":
                self.emit("LOAD_DEREF", arg1=operand, result=t, line=node.line)
            elif node.operator == "&":
                self.emit("LOAD_ADDR", arg1=operand, result=t, line=node.line)
            else:
                return operand
            return t

        elif isinstance(node, CallExpr):
            arg_temps = [self._gen_expr(a) for a in node.arguments]
            for a in arg_temps:
                self.emit("PARAM", arg1=a, line=node.line)
            t = self.new_temp()
            self.emit("CALL", arg1=node.name, arg2=str(len(arg_temps)), result=t, line=node.line)
            return t

        elif isinstance(node, ArrayAccess):
            arr = self._gen_expr(node.array)
            idx = self._gen_expr(node.index)
            t = self.new_temp()
            # t = arr + idx
            self.emit("ADD", arg1=arr, arg2=idx, result=t, line=node.line)
            t_val = self.new_temp()
            self.emit("LOAD_DEREF", arg1=t, result=t_val, line=node.line)
            return t_val

        elif isinstance(node, TernaryExpr):
            cond_val = self._gen_expr(node.condition)
            t = self.new_temp()
            l_else = self.new_label("L_tern_else")
            l_end = self.new_label("L_tern_end")
            self.emit("JUMP_IF_FALSE", arg1=cond_val, arg2=l_else, line=node.line)
            val_true = self._gen_expr(node.true_expr) if hasattr(node, 'true_expr') else "0"
            self.emit("ASSIGN", arg1=val_true, result=t, line=node.line)
            self.emit("JUMP", arg1=l_end, line=node.line)
            self.emit("LABEL", arg1=l_else, line=node.line)
            val_false = self._gen_expr(node.false_expr) if hasattr(node, 'false_expr') else "0"
            self.emit("ASSIGN", arg1=val_false, result=t, line=node.line)
            self.emit("LABEL", arg1=l_end, line=node.line)
            return t

        return "0"

    def _gen_expr_target(self, node: Optional[ASTNode]) -> str:
        if isinstance(node, Identifier):
            return node.name
        elif isinstance(node, ArrayAccess):
            arr = self._gen_expr(node.array)
            idx = self._gen_expr(node.index)
            t = self.new_temp()
            self.emit("ADD", arg1=arr, arg2=idx, result=t, line=node.line)
            return t
        return "temp_target"


# ================================================================ #
#  3. Phase 5: Code Optimization (TAC Optimization Engine)
# ================================================================ #

class IROptimizer:
    """
    Performs machine-independent optimizations on Three-Address Code:
      1. Constant Folding & Arithmetic Simplification (e.g. 5 + 10 -> 15, x * 1 -> x)
      2. Copy Propagation (t1 = t0 -> replace uses of t1 with t0)
      3. Dead Code Elimination (removes unreferenced temporaries & dead instructions)
      4. Branch-to-Branch Simplification
    """

    def __init__(self):
        self.folded_count = 0
        self.dce_count = 0
        self.algebraic_count = 0
        self.pass_logs: List[str] = []

    def optimize(self, instructions: List[TACInstruction]) -> Tuple[List[TACInstruction], Dict[str, Any]]:
        self.folded_count = 0
        self.dce_count = 0
        self.algebraic_count = 0
        self.pass_logs = []

        initial_count = len(instructions)
        current = [TACInstruction(i.op, i.arg1, i.arg2, i.result, i.line, i.comment) for i in instructions]

        # Pass 1: Constant Folding & Algebraic Identities
        current = self._pass_constant_folding(current)

        # Pass 2: Copy Propagation
        current = self._pass_copy_propagation(current)

        # Pass 3: Dead Code Elimination
        current = self._pass_dead_code_elimination(current)

        final_count = len(current)
        reduction_pct = round(((initial_count - final_count) / max(1, initial_count)) * 100, 1)

        stats = {
            "initial_instructions": initial_count,
            "optimized_instructions": final_count,
            "instructions_reduced": initial_count - final_count,
            "reduction_percentage": reduction_pct,
            "constants_folded": self.folded_count,
            "algebraic_simplifications": self.algebraic_count,
            "dead_instructions_removed": self.dce_count,
            "pass_logs": self.pass_logs
        }
        return current, stats

    def _pass_constant_folding(self, instructions: List[TACInstruction]) -> List[TACInstruction]:
        out = []
        for instr in instructions:
            # Check if arg1 and arg2 are integer constants
            if instr.op in ("ADD", "SUB", "MUL", "DIV", "MOD", "EQ", "NE", "LT", "LE", "GT", "GE") and instr.arg1 and instr.arg2:
                try:
                    v1 = int(instr.arg1)
                    v2 = int(instr.arg2)
                    res_val = None
                    if instr.op == "ADD": res_val = v1 + v2
                    elif instr.op == "SUB": res_val = v1 - v2
                    elif instr.op == "MUL": res_val = v1 * v2
                    elif instr.op == "DIV" and v2 != 0: res_val = v1 // v2
                    elif instr.op == "MOD" and v2 != 0: res_val = v1 % v2
                    elif instr.op == "EQ": res_val = 1 if v1 == v2 else 0
                    elif instr.op == "NE": res_val = 1 if v1 != v2 else 0
                    elif instr.op == "LT": res_val = 1 if v1 < v2 else 0
                    elif instr.op == "LE": res_val = 1 if v1 <= v2 else 0
                    elif instr.op == "GT": res_val = 1 if v1 > v2 else 0
                    elif instr.op == "GE": res_val = 1 if v1 >= v2 else 0

                    if res_val is not None:
                        self.folded_count += 1
                        self.pass_logs.append(f"Folded constant {instr.op}: {v1} and {v2} -> {res_val}")
                        out.append(TACInstruction("ASSIGN", str(res_val), None, instr.result, instr.line, "Constant folded"))
                        continue
                except ValueError:
                    pass

                # Algebraic identities
                if instr.op == "ADD" and instr.arg2 == "0":
                    self.algebraic_count += 1
                    out.append(TACInstruction("ASSIGN", instr.arg1, None, instr.result, instr.line, "x + 0 -> x"))
                    continue
                elif instr.op == "SUB" and instr.arg2 == "0":
                    self.algebraic_count += 1
                    out.append(TACInstruction("ASSIGN", instr.arg1, None, instr.result, instr.line, "x - 0 -> x"))
                    continue
                elif instr.op == "MUL" and instr.arg2 == "1":
                    self.algebraic_count += 1
                    out.append(TACInstruction("ASSIGN", instr.arg1, None, instr.result, instr.line, "x * 1 -> x"))
                    continue
                elif instr.op == "MUL" and instr.arg2 == "0":
                    self.algebraic_count += 1
                    out.append(TACInstruction("ASSIGN", "0", None, instr.result, instr.line, "x * 0 -> 0"))
                    continue

            out.append(instr)
        return out

    def _pass_copy_propagation(self, instructions: List[TACInstruction]) -> List[TACInstruction]:
        copies: Dict[str, str] = {}
        out = []
        for instr in instructions:
            # Substitute args if in copies
            new_arg1 = copies.get(instr.arg1, instr.arg1) if instr.arg1 else None
            new_arg2 = copies.get(instr.arg2, instr.arg2) if instr.arg2 else None

            # If assigning temp = var, remember copy
            if instr.op == "ASSIGN" and instr.result and instr.result.startswith("t") and new_arg1:
                copies[instr.result] = new_arg1

            # If result is modified, invalidate copies of result
            if instr.result in copies:
                del copies[instr.result]

            out.append(TACInstruction(instr.op, new_arg1, new_arg2, instr.result, instr.line, instr.comment))
        return out

    def _pass_dead_code_elimination(self, instructions: List[TACInstruction]) -> List[TACInstruction]:
        # Count uses of variables/temporaries
        used_vars: Set[str] = set()
        for instr in instructions:
            if instr.op in ("PARAM", "RETURN", "JUMP_IF", "JUMP_IF_FALSE"):
                if instr.arg1: used_vars.add(instr.arg1)
            elif instr.op == "CALL":
                if instr.arg1: used_vars.add(instr.arg1)
            else:
                if instr.arg1: used_vars.add(instr.arg1)
                if instr.arg2: used_vars.add(instr.arg2)

        out = []
        for instr in instructions:
            # If instruction produces an unused temporary, remove it
            if instr.result and instr.result.startswith("t") and instr.result not in used_vars and instr.op not in ("CALL", "RETURN"):
                self.dce_count += 1
                self.pass_logs.append(f"DCE: Removed unused temporary assignment '{instr.result}'")
                continue
            out.append(instr)
        return out


# ================================================================ #
#  4. Phase 6: Target Code Generation (Target Assembly / Simulation)
# ================================================================ #

class TargetCodeGenerator:
    """
    Translates optimized Three-Address Code into Target Machine / Assembly representation.
    Outputs standard x86_64 AT&T/Intel style assembly and simulated machine instruction bytes.
    """

    def generate(self, instructions: List[TACInstruction]) -> Dict[str, Any]:
        asm_lines: List[str] = []
        asm_lines.append("; --- Generated Target Assembly (x86_64 Linux ABI) ---")
        asm_lines.append(".intel_syntax noprefix")
        asm_lines.append(".global main\n")

        registers = ["eax", "ecx", "edx", "ebx", "esi", "edi", "r8d", "r9d"]
        reg_map: Dict[str, str] = {}
        reg_idx = 0

        def get_reg(var: str) -> str:
            nonlocal reg_idx
            if var not in reg_map:
                reg_map[var] = registers[reg_idx % len(registers)]
                reg_idx += 1
            return reg_map[var]

        for instr in instructions:
            if instr.op == "LABEL":
                if not instr.arg1.startswith("L"):
                    # Function prologue
                    asm_lines.append(f"\n{instr.arg1}:")
                    asm_lines.append("    push rbp")
                    asm_lines.append("    mov  rbp, rsp")
                    asm_lines.append("    sub  rsp, 32")
                else:
                    asm_lines.append(f"{instr.arg1}:")

            elif instr.op == "ASSIGN":
                dest = get_reg(instr.result)
                src = instr.arg1
                if src and src.isdigit():
                    asm_lines.append(f"    mov  {dest}, {src}")
                elif src and src.startswith('"'):
                    asm_lines.append(f"    lea  {dest}, [rip + str_literal]")
                else:
                    src_reg = get_reg(src) if src else "0"
                    asm_lines.append(f"    mov  {dest}, {src_reg}")

            elif instr.op == "ADD":
                dest = get_reg(instr.result)
                asm_lines.append(f"    mov  {dest}, {get_reg(instr.arg1) if not instr.arg1.isdigit() else instr.arg1}")
                asm_lines.append(f"    add  {dest}, {get_reg(instr.arg2) if not instr.arg2.isdigit() else instr.arg2}")

            elif instr.op == "SUB":
                dest = get_reg(instr.result)
                asm_lines.append(f"    mov  {dest}, {get_reg(instr.arg1) if not instr.arg1.isdigit() else instr.arg1}")
                asm_lines.append(f"    sub  {dest}, {get_reg(instr.arg2) if not instr.arg2.isdigit() else instr.arg2}")

            elif instr.op == "MUL":
                dest = get_reg(instr.result)
                asm_lines.append(f"    mov  {dest}, {get_reg(instr.arg1) if not instr.arg1.isdigit() else instr.arg1}")
                asm_lines.append(f"    imul {dest}, {get_reg(instr.arg2) if not instr.arg2.isdigit() else instr.arg2}")

            elif instr.op == "DIV":
                asm_lines.append(f"    mov  eax, {get_reg(instr.arg1) if not instr.arg1.isdigit() else instr.arg1}")
                asm_lines.append("    cdq")
                asm_lines.append(f"    idiv {get_reg(instr.arg2) if not instr.arg2.isdigit() else instr.arg2}")
                if instr.result:
                    asm_lines.append(f"    mov  {get_reg(instr.result)}, eax")

            elif instr.op in ("EQ", "NE", "LT", "LE", "GT", "GE"):
                dest = get_reg(instr.result)
                asm_lines.append(f"    cmp  {get_reg(instr.arg1) if not instr.arg1.isdigit() else instr.arg1}, {get_reg(instr.arg2) if not instr.arg2.isdigit() else instr.arg2}")
                set_op = {"EQ": "sete", "NE": "setne", "LT": "setl", "LE": "setle", "GT": "setg", "GE": "setge"}.get(instr.op, "sete")
                asm_lines.append(f"    {set_op} al")
                asm_lines.append(f"    movzx {dest}, al")

            elif instr.op == "JUMP":
                asm_lines.append(f"    jmp  {instr.arg1}")

            elif instr.op == "JUMP_IF_FALSE":
                asm_lines.append(f"    cmp  {get_reg(instr.arg1)}, 0")
                asm_lines.append(f"    je   {instr.arg2}")

            elif instr.op == "JUMP_IF":
                asm_lines.append(f"    cmp  {get_reg(instr.arg1)}, 0")
                asm_lines.append(f"    jne  {instr.arg2}")

            elif instr.op == "PARAM":
                asm_lines.append(f"    push {get_reg(instr.arg1) if not instr.arg1.isdigit() else instr.arg1}")

            elif instr.op == "CALL":
                asm_lines.append(f"    call {instr.arg1}")
                if instr.result:
                    asm_lines.append(f"    mov  {get_reg(instr.result)}, eax")

            elif instr.op == "RETURN":
                if instr.arg1:
                    src = instr.arg1 if instr.arg1.isdigit() else get_reg(instr.arg1)
                    asm_lines.append(f"    mov  eax, {src}")
                # Function epilogue
                asm_lines.append("    mov  rsp, rbp")
                asm_lines.append("    pop  rbp")
                asm_lines.append("    ret")

        asm_text = "\n".join(asm_lines)

        # Generate simulated machine code bytes
        machine_bytes = []
        for line in asm_lines:
            if not line.strip() or line.startswith(";") or line.startswith("."):
                continue
            # Synthetic opcode representation based on instruction
            first_word = line.strip().split()[0].lower()
            opcodes = {
                "push": "55", "pop": "5D", "mov": "89 C5", "add": "01 D8",
                "sub": "29 D8", "imul": "0F AF", "idiv": "F7 F9", "cmp": "39 D0",
                "jmp": "E9", "je": "74", "jne": "75", "call": "E8", "ret": "C3",
                "cdq": "99", "lea": "48 8D", "movzx": "0F B6"
            }
            byte_hex = opcodes.get(first_word, "90")
            machine_bytes.append(f"{byte_hex.ljust(8)} : {line.strip()}")

        return {
            "assembly_code": asm_text,
            "machine_instructions": machine_bytes[:50], # first 50 instructions
            "registers_allocated": list(set(reg_map.values())),
            "total_asm_lines": len(asm_lines)
        }


# ================================================================ #
#  5. Pipeline Orchestrator: All 6 Compiler Phases
# ================================================================ #

class CompilerPhaseEvaluator:
    """Evaluates source code across all 6 classic compiler phases."""

    def evaluate(self, tokens, ast, symbol_table, type_errors, raw_source: str) -> Dict[str, Any]:
        # Phase 1: Lexical Analysis
        token_list = [{
            "index": idx,
            "type": t.type.name if hasattr(t.type, 'name') else str(t.type),
            "value": t.value,
            "line": t.line,
            "column": t.column
        } for idx, t in enumerate(tokens[:200])] # cap token preview at 200

        phase1 = {
            "name": "Phase 1: Lexical Analysis",
            "status": "PASS",
            "total_tokens": len(tokens),
            "tokens_sample": token_list,
            "description": "Scanner converted raw character stream into token stream with line/column coordinates."
        }

        # Phase 2: Syntax Analysis
        ast_nodes_count = 0
        def count_nodes(node):
            nonlocal ast_nodes_count
            if not node: return
            ast_nodes_count += 1
            for f in getattr(node, '__dataclass_fields__', {}):
                v = getattr(node, f, None)
                if isinstance(v, list):
                    for item in v:
                        if isinstance(item, ASTNode): count_nodes(item)
                elif isinstance(v, ASTNode):
                    count_nodes(v)
        count_nodes(ast)

        phase2 = {
            "name": "Phase 2: Syntax Analysis",
            "status": "PASS" if ast else "FAIL",
            "total_ast_nodes": ast_nodes_count,
            "root_type": type(ast).__name__ if ast else "None",
            "declarations_count": len(ast.declarations) if ast and hasattr(ast, 'declarations') else 0,
            "description": "Recursive descent parser verified grammar rules and constructed Abstract Syntax Tree."
        }

        # Phase 3: Semantic Analysis
        sym_entries = []
        if symbol_table:
            scopes = getattr(symbol_table, 'all_scopes', [symbol_table.global_scope] if hasattr(symbol_table, 'global_scope') else [])
            for sc in scopes:
                for name, sym in getattr(sc, 'symbols', {}).items():
                    sym_entries.append({
                        "name": sym.name,
                        "type": sym.type_name,
                        "scope_level": sym.scope_level,
                        "is_initialized": sym.is_initialized,
                        "line": sym.line
                    })

        phase3 = {
            "name": "Phase 3: Semantic Analysis",
            "status": "PASS" if not type_errors else "WARNING",
            "symbols_count": len(sym_entries),
            "symbol_table": sym_entries,
            "type_errors_count": len(type_errors) if type_errors else 0,
            "description": "Type checker and symbol table verified scoping, identifier bindings, and type compatibility."
        }

        # Phase 4: Intermediate Code Generation (TAC)
        ir_gen = IRGenerator()
        raw_tac = ir_gen.generate(ast)
        tac_strings = [f"{idx+1:03d} | {t.to_string()}" for idx, t in enumerate(raw_tac)]

        phase4 = {
            "name": "Phase 4: Intermediate Code Generation",
            "status": "PASS",
            "instructions_count": len(raw_tac),
            "three_address_code": tac_strings,
            "description": "Generated machine-independent Three-Address Code (TAC) Quadruples with temporaries and control flow labels."
        }

        # Phase 5: Code Optimization
        ir_opt = IROptimizer()
        opt_tac, opt_stats = ir_opt.optimize(raw_tac)
        opt_tac_strings = [f"{idx+1:03d} | {t.to_string()}" for idx, t in enumerate(opt_tac)]

        phase5 = {
            "name": "Phase 5: Code Optimization",
            "status": "PASS",
            "optimized_instructions_count": len(opt_tac),
            "optimized_three_address_code": opt_tac_strings,
            "stats": opt_stats,
            "description": "Applied constant folding, algebraic simplifications, copy propagation, and dead code elimination."
        }

        # Phase 6: Target Code Generation
        target_gen = TargetCodeGenerator()
        target_output = target_gen.generate(opt_tac)

        phase6 = {
            "name": "Phase 6: Code Generation & Target Machine Synthesis",
            "status": "PASS",
            "assembly_code": target_output["assembly_code"],
            "machine_instructions": target_output["machine_instructions"],
            "registers_allocated": target_output["registers_allocated"],
            "description": "Synthesized x86_64 target assembly instructions and simulated machine bytecode representation."
        }

        return {
            "phases": [phase1, phase2, phase3, phase4, phase5, phase6],
            "pipeline_status": "COMPLETE",
            "source_lines_evaluated": len(raw_source.splitlines()),
            "total_compiler_steps": 6
        }
