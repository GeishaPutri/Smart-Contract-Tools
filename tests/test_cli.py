import unittest
from unittest.mock import patch

from solguard.cli import main


class CliTests(unittest.TestCase):
    def test_rules_command(self):
        with patch("builtins.print") as output:
            code = main(["rules"])
        self.assertEqual(code, 0)
        self.assertTrue(output.called)


if __name__ == "__main__":
    unittest.main()
