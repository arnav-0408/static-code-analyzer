"""
Semantic Code Clone Detection (Type-1 & Type-2 Clones).

★ BONUS NOVELTY 3: Detects duplicated logic across functions and blocks.
Uses AST subtree normalization and structural hashing:
  - Type-1: Exact duplicates (identical AST).
  - Type-2: Parameterized clones (identical AST structure where identifiers
            and variable names have been renamed).
  - Type-3: Near-miss clones (subtrees with high structural Jaccard similarity > 80%).

Compiler Concepts: AST Normalization, Structural Subtree Hashing,
                   Tree Canonicalization, Jaccard Similarity on Token Streams.
Part of the Static Code Quality Analyzer.
"""

import hashlib
from dataclasses import dataclass
from typing import List, Dict, Tuple, Set, Optional
from ast_nodes import *


@dataclass
class ClonePair:
    """Represents a pair of code fragments identified as clones."""
    clone_type: str         # "Type-1 (Exact)", "Type-2 (Parameterized)", "Type-3 (Near-miss)"
    func1_name: str
    func1_lines: Tuple[int, int]
    func2_name: str
    func2_lines: Tuple[int, int]
    similarity: float       # 0.0 to 1.0 (1.0 for Type-1 & Type-2)
    token_count: int
    description: str


class ASTNormalizer:
    """
    Transforms AST subtrees into canonical representations
    for clone comparison.
    """

    def canonicalize(self, node: ASTNode, normalize_identifiers: bool = True,
                     normalize_literals: bool = False) -> str:
        """
        Walks the AST and serializes it into a canonical string.
        If normalize_identifiers is True, variable names are replaced with
        sequential placeholders ($ID0, $ID1, ...) based on appearance order.
        """
        id_map: Dict[str, str] = {}
        id_counter = [0]

        def get_placeholder(name: str) -> str:
            if not normalize_identifiers:
                return name
            if name not in id_map:
                id_map[name] = f"$ID{id_counter[0]}"
                id_counter[0] += 1
            return id_map[name]

        def serialize(n: ASTNode) -> str:
            if n is None:
                return "null"

            node_type = type(n).__name__

            if isinstance(n, Identifier):
                return f"Id({get_placeholder(n.name)})"
            elif isinstance(n, IntLiteral):
                val = "$INT" if normalize_literals else str(n.value)
                return f"Int({val})"
            elif isinstance(n, FloatLiteral):
                val = "$FLOAT" if normalize_literals else str(n.value)
                return f"Float({val})"
            elif isinstance(n, StringLiteral):
                val = "$STR" if normalize_literals else n.value
                return f"Str({val})"
            elif isinstance(n, VarDecl):
                name = get_placeholder(n.name)
                init_str = serialize(n.initializer) if n.initializer else "none"
                return f"VarDecl({n.type_name},{name},{init_str})"
            elif isinstance(n, BinaryExpr):
                return f"BinOp({n.operator},{serialize(n.left)},{serialize(n.right)})"
            elif isinstance(n, UnaryExpr):
                return f"UnaryOp({n.operator},{serialize(n.operand)})"
            elif isinstance(n, AssignExpr):
                return f"Assign({n.operator},{serialize(n.target)},{serialize(n.value)})"
            elif isinstance(n, CallExpr):
                args = ",".join(serialize(a) for a in n.arguments)
                callee = get_placeholder(n.name) if normalize_identifiers else n.name
                return f"Call({callee},[{args}])"
            elif isinstance(n, ReturnStmt):
                return f"Return({serialize(n.value)})"
            elif isinstance(n, IfStmt):
                cond = serialize(node.condition) if hasattr(node, 'condition') and node.condition else serialize(n.condition)
                then_b = serialize(n.then_branch)
                else_b = serialize(n.else_branch) if n.else_branch else "none"
                return f"If({cond},{then_b},{else_b})"
            elif isinstance(n, WhileStmt):
                return f"While({serialize(n.condition)},{serialize(n.body)})"
            elif isinstance(n, ForStmt):
                init = serialize(n.init) if n.init else "none"
                cond = serialize(n.condition) if n.condition else "none"
                upd = serialize(n.update) if n.update else "none"
                body = serialize(n.body)
                return f"For({init},{cond},{upd},{body})"
            elif isinstance(n, Block):
                stmts = ";".join(serialize(s) for s in n.statements)
                return f"Block([{stmts}])"
            else:
                # Generic fallback
                return f"{node_type}()"

        return serialize(node)


class CodeCloneDetector:
    """
    Identifies semantic and syntactic code clones across functions.
    """

    def __init__(self, min_statements: int = 2):
        self.min_statements = min_statements
        self.normalizer = ASTNormalizer()

    def detect_clones(self, program: Program) -> List[ClonePair]:
        """Detects Type-1, Type-2, and Type-3 clones in the program."""
        functions = [d for d in program.declarations if isinstance(d, FunctionDecl) and d.body]
        if len(functions) < 2:
            return []

        clones: List[ClonePair] = []

        # Extract features for each function
        func_data = []
        for f in functions:
            stmt_count = len(f.body.statements) if f.body else 0
            if stmt_count < self.min_statements:
                continue

            # Exact canonical string (Type-1)
            exact_str = self.normalizer.canonicalize(f.body, normalize_identifiers=False)
            exact_hash = hashlib.sha256(exact_str.encode()).hexdigest()

            # Parameterized canonical string (Type-2)
            param_str = self.normalizer.canonicalize(f.body, normalize_identifiers=True)
            param_hash = hashlib.sha256(param_str.encode()).hexdigest()

            start_line = f.line
            end_line = self._get_end_line(f.body)

            func_data.append({
                'func': f,
                'name': f.name,
                'start_line': start_line,
                'end_line': end_line,
                'stmt_count': stmt_count,
                'exact_str': exact_str,
                'exact_hash': exact_hash,
                'param_str': param_str,
                'param_hash': param_hash,
            })

        # Pairwise comparison
        for i in range(len(func_data)):
            for j in range(i + 1, len(func_data)):
                f1 = func_data[i]
                f2 = func_data[j]

                # Check Type-1 (Exact duplicate)
                if f1['exact_hash'] == f2['exact_hash']:
                    clones.append(ClonePair(
                        clone_type="Type-1 (Exact Clone)",
                        func1_name=f1['name'],
                        func1_lines=(f1['start_line'], f1['end_line']),
                        func2_name=f2['name'],
                        func2_lines=(f2['start_line'], f2['end_line']),
                        similarity=1.0,
                        token_count=f1['stmt_count'],
                        description=f"Functions '{f1['name']}' and '{f2['name']}' have identical logic and variable names."
                    ))
                # Check Type-2 (Parameterized duplicate)
                elif f1['param_hash'] == f2['param_hash']:
                    clones.append(ClonePair(
                        clone_type="Type-2 (Parameterized Clone)",
                        func1_name=f1['name'],
                        func1_lines=(f1['start_line'], f1['end_line']),
                        func2_name=f2['name'],
                        func2_lines=(f2['start_line'], f2['end_line']),
                        similarity=1.0,
                        token_count=f1['stmt_count'],
                        description=f"Functions '{f1['name']}' and '{f2['name']}' have identical algorithmic structure with renamed identifiers."
                    ))
                # Check Type-3 (Near-miss duplicate via Jaccard similarity)
                else:
                    jaccard = self._jaccard_similarity(f1['param_str'], f2['param_str'])
                    if jaccard >= 0.75:
                        clones.append(ClonePair(
                            clone_type="Type-3 (Near-Miss Clone)",
                            func1_name=f1['name'],
                            func1_lines=(f1['start_line'], f1['end_line']),
                            func2_name=f2['name'],
                            func2_lines=(f2['start_line'], f2['end_line']),
                            similarity=round(jaccard, 2),
                            token_count=min(f1['stmt_count'], f2['stmt_count']),
                            description=f"Functions '{f1['name']}' and '{f2['name']}' share {int(jaccard*100)}% structural similarity."
                        ))

        return clones

    def _get_end_line(self, node: ASTNode) -> int:
        """Find the maximum line number within a node."""
        max_line = node.line
        for attr in vars(node).values():
            if isinstance(attr, ASTNode):
                max_line = max(max_line, self._get_end_line(attr))
            elif isinstance(attr, list):
                for item in attr:
                    if isinstance(item, ASTNode):
                        max_line = max(max_line, self._get_end_line(item))
        return max_line

    def _jaccard_similarity(self, s1: str, s2: str, k: int = 5) -> float:
        """Computes k-shingle Jaccard similarity between two serialized strings."""
        if len(s1) < k or len(s2) < k:
            return 0.0

        shingles1 = {s1[i:i+k] for i in range(len(s1) - k + 1)}
        shingles2 = {s2[i:i+k] for i in range(len(s2) - k + 1)}

        intersection = shingles1.intersection(shingles2)
        union = shingles1.union(shingles2)

        return len(intersection) / len(union) if union else 0.0
