"""
Call Graph & Inter-Procedural Analysis.

Builds a directed call graph representing caller -> callee relationships:
  - Detects recursive functions (self-recursion and mutual recursion / cycles).
  - Detects dead / unreachable functions (functions never called from entry points).
  - Computes call metrics: fan-in, fan-out.
  - Generates Graphviz DOT and ASCII graph representations.

Compiler Concepts: Inter-procedural Analysis, Call Graph Construction,
                   Cycle Detection (Tarjan / DFS), Reachability Analysis.
Part of the Static Code Quality Analyzer.
"""

from dataclasses import dataclass, field
from typing import Dict, Set, List, Tuple, Optional
from ast_nodes import *


@dataclass
class CallNode:
    """A node in the call graph representing a function."""
    name: str
    line: int
    is_defined: bool = True
    callees: Set[str] = field(default_factory=set)    # functions this node calls (fan-out)
    callers: Set[str] = field(default_factory=set)    # functions calling this node (fan-in)


class CallGraph:
    """Directed graph of function calls across the program."""

    def __init__(self):
        self.nodes: Dict[str, CallNode] = {}

    def add_function(self, name: str, line: int, is_defined: bool = True) -> CallNode:
        if name not in self.nodes:
            self.nodes[name] = CallNode(name=name, line=line, is_defined=is_defined)
        return self.nodes[name]

    def add_call(self, caller: str, callee: str):
        if caller not in self.nodes:
            self.add_function(caller, 0)
        if callee not in self.nodes:
            self.add_function(callee, 0, is_defined=False)

        self.nodes[caller].callees.add(callee)
        self.nodes[callee].callers.add(caller)

    def find_recursive_functions(self) -> Set[str]:
        """Identifies direct and mutually recursive functions via DFS cycle finding."""
        recursive = set()

        def dfs(curr: str, visited: Set[str], path: List[str]):
            for neighbor in self.nodes.get(curr, CallNode(curr, 0)).callees:
                if neighbor in path:
                    # Cycle found! All nodes in path from neighbor onwards are in the cycle
                    idx = path.index(neighbor)
                    recursive.update(path[idx:])
                elif neighbor not in visited:
                    visited.add(neighbor)
                    dfs(neighbor, visited, path + [neighbor])

        for name in self.nodes:
            dfs(name, set([name]), [name])

        return recursive

    def find_dead_functions(self, entry_points: Set[str] = None) -> List[str]:
        """
        Finds defined functions that are never called and not in entry points
        (default entry point is 'main').
        """
        if entry_points is None:
            entry_points = {'main'}

        # Reachable functions from entry points
        reachable = set()

        def dfs(curr: str):
            if curr in reachable:
                return
            reachable.add(curr)
            if curr in self.nodes:
                for callee in self.nodes[curr].callees:
                    dfs(callee)

        for ep in entry_points:
            if ep in self.nodes:
                dfs(ep)

        dead = []
        for name, node in self.nodes.items():
            if node.is_defined and name not in entry_points and name not in reachable:
                dead.append(name)

        return dead

    def to_dot(self) -> str:
        """Exports graph in Graphviz DOT format."""
        lines = ["digraph CallGraph {", '    rankdir="LR";', '    node [shape=box, style=rounded, fontname="Arial"];']
        recursive = self.find_recursive_functions()
        dead = set(self.find_dead_functions())

        for name, node in self.nodes.items():
            attrs = []
            if name in recursive:
                attrs.append('color="crimson", style="rounded,filled", fillcolor="#ffdddd"')
            elif name in dead:
                attrs.append('color="gray", style="rounded,dashed", fontcolor="gray"')
            elif name == "main":
                attrs.append('color="darkgreen", style="rounded,filled", fillcolor="#ddffdd"')

            attr_str = f" [{', '.join(attrs)}]" if attrs else ""
            lines.append(f'    "{name}"{attr_str};')

        for caller, node in self.nodes.items():
            for callee in sorted(node.callees):
                lines.append(f'    "{caller}" -> "{callee}";')

        lines.append("}")
        return "\n".join(lines)

    def to_ascii(self) -> str:
        """Returns clean text representation."""
        lines = []
        for name, node in sorted(self.nodes.items()):
            callees = ", ".join(sorted(node.callees)) if node.callees else "(none)"
            lines.append(f"  {name:15} -> {callees}")
        return "\n".join(lines)


class CallGraphBuilder(ASTVisitor):
    """Constructs the CallGraph by traversing AST function definitions."""

    def __init__(self):
        self.graph = CallGraph()
        self.current_function: Optional[str] = None

    def build(self, program: Program) -> CallGraph:
        self.visit(program)
        return self.graph

    def visit_FunctionDecl(self, node: FunctionDecl):
        prev = self.current_function
        self.current_function = node.name
        self.graph.add_function(node.name, node.line, is_defined=node.is_definition)

        if node.body:
            self.visit(node.body)

        self.current_function = prev

    def visit_CallExpr(self, node: CallExpr):
        if self.current_function:
            self.graph.add_call(self.current_function, node.name)
        self.generic_visit(node)
