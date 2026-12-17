"""
Control Flow Graph (CFG) builder.

Constructs a directed graph of basic blocks from function ASTs.
Used for unreachable code detection, cyclomatic/cognitive complexity,
and data flow analysis.

Compiler Concepts: Basic Blocks, Control Flow Graphs, Graph Algorithms.
Part of the Static Code Quality Analyzer.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Set, Dict
from ast_nodes import *


@dataclass
class BasicBlock:
    """
    A maximal sequence of straight-line statements with
    a single entry point and single exit point.
    """
    id: int
    statements: List[ASTNode] = field(default_factory=list)
    successors: List['BasicBlock'] = field(default_factory=list)
    predecessors: List['BasicBlock'] = field(default_factory=list)
    is_entry: bool = False
    is_exit: bool = False
    label: str = ""          # human-readable label for visualization

    @property
    def name(self) -> str:
        return f"BB{self.id}_{self.label}" if self.label else f"BB{self.id}"

    def add_successor(self, block: 'BasicBlock'):
        if block not in self.successors:
            self.successors.append(block)
        if self not in block.predecessors:
            block.predecessors.append(self)

    def __repr__(self):
        succ_ids = [b.id for b in self.successors]
        return f"BB{self.id}({self.label}, stmts={len(self.statements)}, succ={succ_ids})"

    def __hash__(self):
        return hash(self.id)

    def __eq__(self, other):
        return isinstance(other, BasicBlock) and self.id == other.id


class CFGBuilder:
    """Builds a Control Flow Graph from a function's AST body."""

    def __init__(self):
        self._block_counter = 0
        self.blocks: List[BasicBlock] = []

    def _new_block(self, label: str = "") -> BasicBlock:
        block = BasicBlock(id=self._block_counter, label=label)
        self._block_counter += 1
        self.blocks.append(block)
        return block

    def build(self, func: FunctionDecl) -> Optional[BasicBlock]:
        """
        Build a CFG from a function definition.
        Returns the entry block, or None if not a definition.
        """
        if func.body is None:
            return None

        self._block_counter = 0
        self.blocks = []

        entry = self._new_block(f"entry:{func.name}")
        entry.is_entry = True

        exit_block = self._new_block(f"exit:{func.name}")
        exit_block.is_exit = True

        # Process the function body
        after_body = self._process_block(func.body, entry, exit_block, exit_block)

        # If body doesn't end with return / break, connect to exit
        if after_body and after_body != exit_block:
            after_body.add_successor(exit_block)

        return entry

    def _process_block(self, block: Block, current: BasicBlock,
                       exit_block: BasicBlock,
                       loop_exit: Optional[BasicBlock] = None,
                       loop_header: Optional[BasicBlock] = None) -> Optional[BasicBlock]:
        """
        Process a block of statements.
        Returns the block that control flows to after the block, or None if
        all paths terminate (return/break/continue).
        """
        for stmt in block.statements:
            result = self._process_stmt(stmt, current, exit_block, loop_exit, loop_header)
            if result is None:
                return None  # control flow terminated
            current = result
        return current

    def _process_stmt(self, stmt: ASTNode, current: BasicBlock,
                      exit_block: BasicBlock,
                      loop_exit: Optional[BasicBlock] = None,
                      loop_header: Optional[BasicBlock] = None) -> Optional[BasicBlock]:
        """
        Process a single statement.
        Returns the block to continue from, or None if terminated.
        """
        if isinstance(stmt, (VarDecl, ExpressionStmt)):
            current.statements.append(stmt)
            return current

        if isinstance(stmt, ReturnStmt):
            current.statements.append(stmt)
            current.add_successor(exit_block)
            return None  # control terminates

        if isinstance(stmt, BreakStmt):
            current.statements.append(stmt)
            if loop_exit:
                current.add_successor(loop_exit)
            return None

        if isinstance(stmt, ContinueStmt):
            current.statements.append(stmt)
            if loop_header:
                current.add_successor(loop_header)
            return None

        if isinstance(stmt, Block):
            return self._process_block(stmt, current, exit_block, loop_exit, loop_header)

        if isinstance(stmt, IfStmt):
            return self._process_if(stmt, current, exit_block, loop_exit, loop_header)

        if isinstance(stmt, WhileStmt):
            return self._process_while(stmt, current, exit_block)

        if isinstance(stmt, ForStmt):
            return self._process_for(stmt, current, exit_block)

        if isinstance(stmt, DoWhileStmt):
            return self._process_do_while(stmt, current, exit_block)

        if isinstance(stmt, SwitchStmt):
            return self._process_switch(stmt, current, exit_block, loop_header)

        # Unknown statement type: just add to current block
        current.statements.append(stmt)
        return current

    def _process_if(self, stmt: IfStmt, current: BasicBlock,
                    exit_block: BasicBlock,
                    loop_exit: Optional[BasicBlock],
                    loop_header: Optional[BasicBlock]) -> Optional[BasicBlock]:
        """Process an if-else statement."""
        current.statements.append(stmt)  # condition evaluation

        then_block = self._new_block("if_then")
        merge_block = self._new_block("if_merge")

        current.add_successor(then_block)

        if stmt.else_branch:
            else_block = self._new_block("if_else")
            current.add_successor(else_block)

            then_end = self._process_stmt_or_block(stmt.then_branch, then_block,
                                                    exit_block, loop_exit, loop_header)
            else_end = self._process_stmt_or_block(stmt.else_branch, else_block,
                                                    exit_block, loop_exit, loop_header)

            if then_end:
                then_end.add_successor(merge_block)
            if else_end:
                else_end.add_successor(merge_block)

            if then_end is None and else_end is None:
                return None  # both branches terminate
        else:
            current.add_successor(merge_block)  # false branch goes to merge
            then_end = self._process_stmt_or_block(stmt.then_branch, then_block,
                                                    exit_block, loop_exit, loop_header)
            if then_end:
                then_end.add_successor(merge_block)

        return merge_block

    def _process_while(self, stmt: WhileStmt, current: BasicBlock,
                       exit_block: BasicBlock) -> Optional[BasicBlock]:
        """Process a while loop."""
        header = self._new_block("while_header")
        body_block = self._new_block("while_body")
        after_block = self._new_block("while_after")

        current.add_successor(header)
        header.statements.append(stmt)  # condition

        header.add_successor(body_block)   # condition true
        header.add_successor(after_block)  # condition false

        body_end = self._process_stmt_or_block(stmt.body, body_block,
                                                exit_block, after_block, header)
        if body_end:
            body_end.add_successor(header)  # loop back

        return after_block

    def _process_for(self, stmt: ForStmt, current: BasicBlock,
                     exit_block: BasicBlock) -> Optional[BasicBlock]:
        """Process a for loop."""
        # Init
        if stmt.init:
            current.statements.append(stmt.init)

        header = self._new_block("for_header")
        body_block = self._new_block("for_body")
        update_block = self._new_block("for_update")
        after_block = self._new_block("for_after")

        current.add_successor(header)
        header.statements.append(stmt)  # condition

        header.add_successor(body_block)   # condition true
        header.add_successor(after_block)  # condition false

        body_end = self._process_stmt_or_block(stmt.body, body_block,
                                                exit_block, after_block, update_block)
        if body_end:
            body_end.add_successor(update_block)

        if stmt.update:
            update_block.statements.append(ExpressionStmt(expression=stmt.update))
        update_block.add_successor(header)  # loop back

        return after_block

    def _process_do_while(self, stmt: DoWhileStmt, current: BasicBlock,
                          exit_block: BasicBlock) -> Optional[BasicBlock]:
        """Process a do-while loop."""
        body_block = self._new_block("do_body")
        cond_block = self._new_block("do_cond")
        after_block = self._new_block("do_after")

        current.add_successor(body_block)

        body_end = self._process_stmt_or_block(stmt.body, body_block,
                                                exit_block, after_block, body_block)
        if body_end:
            body_end.add_successor(cond_block)

        cond_block.statements.append(stmt)
        cond_block.add_successor(body_block)  # true: loop
        cond_block.add_successor(after_block)  # false: exit

        return after_block

    def _process_switch(self, stmt: SwitchStmt, current: BasicBlock,
                        exit_block: BasicBlock,
                        loop_header: Optional[BasicBlock]) -> Optional[BasicBlock]:
        """Process a switch statement."""
        current.statements.append(stmt)
        after_block = self._new_block("switch_after")

        all_terminate = True
        has_default = False

        for case in stmt.cases:
            case_block = self._new_block(f"case_{case.value}" if not case.is_default else "default")
            current.add_successor(case_block)
            if case.is_default:
                has_default = True

            case_current = case_block
            for case_stmt in case.body:
                result = self._process_stmt(case_stmt, case_current,
                                            exit_block, after_block, loop_header)
                if result is None:
                    break
                case_current = result
            else:
                if case_current:
                    case_current.add_successor(after_block)
                    all_terminate = False

        if not has_default:
            current.add_successor(after_block)
            all_terminate = False

        if all_terminate and has_default:
            return None
        return after_block

    def _process_stmt_or_block(self, node: ASTNode, current: BasicBlock,
                                exit_block: BasicBlock,
                                loop_exit: Optional[BasicBlock] = None,
                                loop_header: Optional[BasicBlock] = None) -> Optional[BasicBlock]:
        """Process a node that may be a Block or a single statement."""
        if isinstance(node, Block):
            return self._process_block(node, current, exit_block, loop_exit, loop_header)
        else:
            return self._process_stmt(node, current, exit_block, loop_exit, loop_header)

    def get_all_blocks(self) -> List[BasicBlock]:
        """Return all basic blocks."""
        return self.blocks

    def get_reachable_blocks(self, entry: BasicBlock) -> Set[BasicBlock]:
        """BFS/DFS to find all blocks reachable from entry."""
        visited: Set[BasicBlock] = set()
        stack = [entry]
        while stack:
            block = stack.pop()
            if block in visited:
                continue
            visited.add(block)
            for succ in block.successors:
                stack.append(succ)
        return visited

    def to_ascii(self) -> str:
        """Returns clean ASCII graph of basic blocks and edges."""
        lines = []
        for b in self.blocks:
            succs = ", ".join(s.name for s in b.successors) if b.successors else "(exit)"
            lines.append(f"  [{b.name:15}] ({len(b.statements)} stmts) -> {succs}")
        return "\n".join(lines)

    def to_dot(self, func_name: str = "cfg") -> str:
        """Exports CFG in Graphviz DOT format."""
        lines = [f"digraph {func_name} {{", '    rankdir="TB";', '    node [shape=box, fontname="Courier"];']
        for b in self.blocks:
            label = f"{b.name}\\n({len(b.statements)} stmts)"
            lines.append(f'    "{b.name}" [label="{label}"];')
            for succ in b.successors:
                lines.append(f'    "{b.name}" -> "{succ.name}";')
        lines.append("}")
        return "\n".join(lines)

