import ast
import tempfile
import unittest
from pathlib import Path
from reachability_audit import audit, dead_statements


class ReachabilityTests(unittest.TestCase):
    def test_direct_terminator_not_conditional_return(self):
        self.assertEqual(dead_statements(ast.parse(
            "def f(x):\n    if x:\n        return 1\n    print(x)\n    return 2\n    print('dead')\n"
        )), [6])

    def test_runtime_and_test_references_are_separated(self):
        fixture = {
            "backend/app/main.py": "from app.service import live\nlive()\n",
            "backend/app/service.py": "def live():\n    return 1\n\ndef tool_only():\n    return 2\n\ndef orphan():\n    return 3\n\n@register\ndef handler():\n    return 4\n",
            "backend/app/detached.py": "def detached():\n    return None\n",
            "backend/tests/test_service.py": "from app.service import tool_only\ntool_only()\n",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path, source in fixture.items():
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(source, encoding="utf-8")
            report = audit(root, sorted(fixture))
        self.assertEqual(report["summary"]["backend_modules"], 3)
        self.assertEqual([item["module"] for item in report["modules_without_static_root_path"]], ["app.detached"])
        categories = {item["name"]: item["category"] for item in report["symbol_candidates"]}
        self.assertNotIn("live", categories)
        self.assertEqual(categories["tool_only"], "tooling_reference_only")
        self.assertEqual(categories["orphan"], "no_observed_identifier_reference")
        self.assertEqual(categories["handler"], "decorated_or_dynamic")

    def test_quoted_annotation_is_a_reference(self):
        from reachability_audit import names
        refs = names(ast.parse('class Coverage: pass\ndef consume(value: "Coverage") -> "Coverage":\n    return value\n'))
        self.assertEqual(refs["Coverage"], 2)
