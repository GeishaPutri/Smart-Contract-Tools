import unittest

from solguard.github import validate_github_url


class GitHubUrlTests(unittest.TestCase):
    def test_accepts_public_https_repository(self):
        result = validate_github_url("https://github.com/OpenZeppelin/openzeppelin-contracts")
        self.assertEqual(result, "https://github.com/OpenZeppelin/openzeppelin-contracts.git")

    def test_rejects_non_github_url(self):
        with self.assertRaises(ValueError):
            validate_github_url("https://example.com/owner/repository")

    def test_rejects_credentials(self):
        with self.assertRaises(ValueError):
            validate_github_url("https://user:password@github.com/owner/repository")

    def test_rejects_extra_path(self):
        with self.assertRaises(ValueError):
            validate_github_url("https://github.com/owner/repository/issues")


if __name__ == "__main__":
    unittest.main()
