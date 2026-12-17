import tempfile
import unittest
from pathlib import Path

from analyzer import analyze_url
from app import app, init_db, query


class AnalyzerTests(unittest.TestCase):
    def test_ordinary_address_is_low_risk(self):
        self.assertEqual(analyze_url("https://www.python.org")["level"], "Low")

    def test_training_example_raises_warnings(self):
        result = analyze_url("http://secure-login-example.test/account/verify")
        self.assertEqual((result["level"], result["score"]), ("Medium", 47))

    def test_words_match_whole_words_only(self):
        self.assertEqual(analyze_url("https://freedom.example.com")["score"], 0)

    def test_secrets_are_hidden(self):
        shown = analyze_url("https://user:pass@example.com/a?token=abc")["submitted"]
        for secret in ("user", "pass", "abc"):
            self.assertNotIn(secret, shown)

    def test_invalid_input_is_rejected(self):
        for bad in ("", "hello", "two words.com", "ftp://example.com",
                    "javascript:alert(1)", "http://[bad", "example.com:99999"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                analyze_url(bad)


class PageTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        app.config.update(TESTING=True, DATABASE=Path(folder.name) / "test.db")
        init_db()
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["csrf_token"] = "test"

    def test_pages_load(self):
        for page in ("/", "/learn", "/quiz", "/history", "/about"):
            self.assertEqual(self.client.get(page).status_code, 200, page)

    def test_scan_is_saved(self):
        response = self.client.post("/analyze", data={"url": "example.com", "csrf_token": "test"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(query("SELECT COUNT(*) FROM scans")[0][0], 1)

    def test_quiz_is_graded_and_saved(self):
        answers = {"q0": 1, "q1": 1, "q2": 2, "q3": 0, "q4": 1, "csrf_token": "test"}
        self.assertEqual(self.client.post("/quiz", data=answers).status_code, 200)
        self.assertEqual(query("SELECT score FROM quiz_results")[0][0], 5)

    def test_post_without_token_is_blocked(self):
        response = self.client.post("/analyze", data={"url": "example.com"})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
