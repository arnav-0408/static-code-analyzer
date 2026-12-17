"""
Comprehensive Test Suite for Static Code Quality Analyzer.

Verifies:
  - Lexical Analysis
  - Syntax Analysis & AST Construction
  - Symbol Table & Type Checking
  - Control Flow Graph Generation
  - Static Analysis Passes (Control Flow & Data Flow)
  - ★ Novelty 1: Cognitive Complexity Calculation
  - ★ Novelty 2: Auto-Fix Engine & Code Synthesis
  - ★ Novelty 3: Semantic Code Clone Detection
  - Call Graph Analysis

Run with: python test_analyzer.py
"""

import unittest
from lexer import Lexer
from tokens import TokenType
from parser import Parser
from ast_nodes import *
from type_checker import TypeChecker
from cfg import CFGBuilder
from analysis import (
    ControlFlowAnalyzer, DataFlowAnalyzer, MetricsAnalyzer,
    StyleAnalyzer, Severity
)
from autofix import AutoFixEngine, ASTUnparser
from clones import CodeCloneDetector
from callgraph import CallGraphBuilder


class TestLexer(unittest.TestCase):
    def test_basic_tokenization(self):
        code = "int main() { return 42; }"
        lexer = Lexer(code)
        tokens = lexer.tokenize()
        self.assertEqual(len(lexer.errors), 0)
        types = [t.type for t in tokens if t.type != TokenType.EOF]
        self.assertEqual(types, [
            TokenType.INT, TokenType.IDENTIFIER,
            TokenType.LPAREN, TokenType.RPAREN,
            TokenType.LBRACE, TokenType.RETURN,
            TokenType.INT_LITERAL, TokenType.SEMICOLON,
            TokenType.RBRACE
        ])


class TestParser(unittest.TestCase):
    def test_function_and_if_parsing(self):
        code = """
        int max(int a, int b) {
            if (a > b) {
                return a;
            } else {
                return b;
            }
        }
        """
        tokens = Lexer(code).tokenize()
        parser = Parser(tokens)
        ast = parser.parse()
        self.assertEqual(len(parser.errors), 0)
        self.assertIsInstance(ast, Program)
        self.assertEqual(len(ast.declarations), 1)
        self.assertIsInstance(ast.declarations[0], FunctionDecl)
        func = ast.declarations[0]
        self.assertEqual(func.name, "max")
        self.assertEqual(len(func.params), 2)


class TestSemanticAnalysis(unittest.TestCase):
    def test_undeclared_variable(self):
        code = """
        void foo(void) {
            x = 10;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        tc = TypeChecker()
        tc.check(ast)
        self.assertTrue(any("undeclared" in err.message.lower() for err in tc.errors))


class TestCFG(unittest.TestCase):
    def test_cfg_block_generation(self):
        code = """
        int test(int x) {
            if (x > 0) {
                return 1;
            }
            return 0;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        func = ast.declarations[0]
        builder = CFGBuilder()
        entry = builder.build(func)
        reachable = builder.get_reachable_blocks(entry)
        self.assertGreaterEqual(len(reachable), 3)


class TestAnalysisPasses(unittest.TestCase):
    def test_uninitialized_variable_detection(self):
        code = """
        int test(void) {
            int uninit;
            return uninit;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        dfa = DataFlowAnalyzer()
        issues = dfa.analyze(ast.declarations[0])
        self.assertTrue(any(i.code in ("DFA-001", "DFA-002") for i in issues))

    def test_unreachable_code_detection(self):
        code = """
        int test(void) {
            return 1;
            int x = 2;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        func = ast.declarations[0]
        cfg = CFGBuilder()
        entry = cfg.build(func)
        cfa = ControlFlowAnalyzer()
        issues = cfa.analyze(func, cfg, entry)
        self.assertTrue(any(i.code in ("CFA-001", "CFA-003") for i in issues))


class TestNovelty1CognitiveComplexity(unittest.TestCase):
    def test_nesting_penalty_increases_cognitive(self):
        # 3 nested levels: if -> if -> while
        nested_code = """
        void nested(int a, int b, int c) {
            if (a > 0) {
                if (b > 0) {
                    while (c > 0) {
                        c = c - 1;
                    }
                }
            }
        }
        """
        tokens = Lexer(nested_code).tokenize()
        ast = Parser(tokens).parse()
        ma = MetricsAnalyzer()
        fm = ma.compute_metrics(ast.declarations[0], tokens)
        # Nesting penalty: if(+1), nested if(+2), nested while(+3) => Cognitive >= 6
        self.assertGreaterEqual(fm.cognitive_complexity, 6)
        # Cyclomatic complexity is only 4 (1 base + 1 + 1 + 1)
        self.assertEqual(fm.cyclomatic_complexity, 4)
        # Cognitive complexity clearly exceeds cyclomatic due to cognitive nesting burden!
        self.assertGreater(fm.cognitive_complexity, fm.cyclomatic_complexity)


class TestNovelty2AutoFixEngine(unittest.TestCase):
    def test_auto_initialize_uninitialized_variable(self):
        code = """
        int run(void) {
            int uninit;
            return uninit;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        dfa = DataFlowAnalyzer()
        issues = dfa.analyze(ast.declarations[0])

        engine = AutoFixEngine()
        fixed_source, fixes, diff = engine.fix_program(ast, issues, code)

        self.assertGreater(len(fixes), 0)
        self.assertIn("int uninit = 0;", fixed_source)
        self.assertIn("+", diff)

    def test_prune_unreachable_code(self):
        code = """
        int run(void) {
            return 42;
            int dead = 100;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        func = ast.declarations[0]
        cfg = CFGBuilder()
        entry = cfg.build(func)
        cfa = ControlFlowAnalyzer()
        issues = cfa.analyze(func, cfg, entry)

        engine = AutoFixEngine()
        fixed_source, fixes, diff = engine.fix_program(ast, issues, code)

        self.assertNotIn("int dead = 100;", fixed_source)
        self.assertIn("-", diff)


class TestNovelty3CodeClones(unittest.TestCase):
    def test_parameterized_clone_detection(self):
        code = """
        int calc_a(int x, int y) {
            int z = x + y;
            return z * 2;
        }

        int calc_b(int p, int q) {
            int r = p + q;
            return r * 2;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        detector = CodeCloneDetector()
        clones = detector.detect_clones(ast)

        self.assertEqual(len(clones), 1)
        self.assertEqual(clones[0].clone_type, "Type-2 (Parameterized Clone)")
        self.assertEqual(clones[0].similarity, 1.0)


class TestCallGraph(unittest.TestCase):
    def test_call_graph_and_dead_function(self):
        code = """
        void unused_helper(void) {
            int a = 1;
        }

        void active_helper(void) {
            int b = 2;
        }

        int main(void) {
            active_helper();
            return 0;
        }
        """
        tokens = Lexer(code).tokenize()
        ast = Parser(tokens).parse()
        cg = CallGraphBuilder().build(ast)
        dead = cg.find_dead_functions()

        self.assertIn("unused_helper", dead)
        self.assertNotIn("active_helper", dead)


class TestSafetyAnalyzer(unittest.TestCase):
    def test_user_code_all_four_bugs(self):
        from server import run_pipeline
        code = """
        #include <stdio.h>

        int main() {
            int a = 10, b = 0;
            int arr[3] = {1, 2, 3};

            printf("Sum = %d\\n", a + b);
            printf("Result = %d\\n", a / b);
            printf("Value = %d\\n", arr[5]);

            if (a = 5) {
                printf("a is 5\\n");
            }

            printf("Hello World!\\n")

            return 0;
        }
        """
        result = run_pipeline(code, "c")
        self.assertTrue(result["success"])
        codes = [i["code"] for i in result["issues"]]
        
        # Verify all 4 bugs are detected
        self.assertIn("DIV-001", codes)   # Bug 1: Division by zero
        self.assertIn("ARR-001", codes)   # Bug 2: Array bounds violation
        self.assertIn("BUG-001", codes)   # Bug 3: Assignment in condition
        self.assertIn("SYN-001", codes)   # Bug 4: Missing semicolon


if __name__ == "__main__":
    unittest.main()
