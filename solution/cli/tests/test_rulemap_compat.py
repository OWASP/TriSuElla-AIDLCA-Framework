import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trisuella_cli import rulemap


class RuleMapCompatibilityTests(unittest.TestCase):
    def test_write_and_output_do_not_use_write_text_newline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            master = root / rulemap.MASTER_RULES_REL
            master.parent.mkdir(parents=True)
            master.write_text("- **TRISU-ZTC-01 [HIGH]**: **Example**\n", encoding="utf-8")
            output = root / "custom" / "map.md"
            with patch.object(Path, "write_text", side_effect=TypeError("unexpected keyword argument 'newline'")):
                self.assertEqual(rulemap.cmd_map(root, write=True), 0)
                self.assertEqual(rulemap.cmd_map(root, output_file=str(output)), 0)
            default = root / rulemap.ENFORCEMENT_MAP_REL
            self.assertEqual(default.read_bytes(), output.read_bytes())
            self.assertNotIn(b"\r\n", output.read_bytes())


if __name__ == "__main__":
    unittest.main()
