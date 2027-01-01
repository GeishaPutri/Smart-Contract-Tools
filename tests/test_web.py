import unittest

from solguard.web import run_command


class WebTerminalTests(unittest.TestCase):
    def test_rules_command_is_allowed(self):
        code, output = run_command("rules")
        self.assertEqual(code, 0)
        self.assertIn("Built-in rules", output)

    def test_arbitrary_shell_command_is_rejected(self):
        code, output = run_command("whoami")
        self.assertEqual(code, 2)
        self.assertIn("Unsupported command", output)

    def test_web_output_paths_are_rejected(self):
        code, output = run_command("scan . --output report.json")
        self.assertEqual(code, 2)
        self.assertIn("cannot write arbitrary report paths", output)

    def test_web_api_key_command_is_rejected(self):
        code, output = run_command("config set-api-key openai")
        self.assertEqual(code, 2)
        self.assertIn("API-key form", output)


if __name__ == "__main__":
    unittest.main()
