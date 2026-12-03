import unittest
from datetime import datetime, timezone

from app.main import Article, CATEGORIES, build_email, classify, fallback_summary, safe_url, title_is_duplicate


class AgentUnitTests(unittest.TestCase):
    def test_category_classification(self):
        self.assertEqual(classify("Critical zero-day patch released", "Security teams should update"), "Cybersecurity and Ethical Hacking")
        self.assertEqual(classify("African fintech startup raises funding", "Kenya technology company"), "African Technology Developments")
        self.assertEqual(classify("A new language feature for developers", "Software tools"), "Software Engineering and Programming")

    def test_fallback_does_not_claim_independent_facts(self):
        summary, significance = fallback_summary("New chip announced", "<p>Vendor says the device is available today.</p>")
        self.assertIn("Vendor says", summary)
        self.assertIn("not been independently verified", significance)

    def test_cross_publisher_duplicate_detection(self):
        self.assertTrue(title_is_duplicate("Major cloud provider announces new AI model", ["Major cloud provider announces a new AI model"]))
        self.assertFalse(title_is_duplicate("New laptop reviews released", ["Security researchers find a new browser vulnerability"]))

    def test_feed_url_ssrf_guard(self):
        self.assertFalse(safe_url("file:///etc/passwd"))
        self.assertFalse(safe_url("http://127.0.0.1/feed.xml"))
        self.assertFalse(safe_url("http://localhost/private"))

    def test_email_has_html_plaintext_and_original_link(self):
        item = Article(title="A safer internet", url="https://publisher.example/story", publisher="Publisher", published_at=datetime(2026, 12, 1, tzinfo=timezone.utc), summary="Publisher description", significance="Relevant to operators", category=CATEGORIES[1], verification_status="Unverified")
        html_body, text_body = build_email("Morning", [item], "reader@example.com")
        self.assertIn("IT &amp; ICT Intelligence Report", html_body)
        self.assertIn("Edition #", html_body)
        self.assertIn("Opportunities", html_body)
        self.assertIn("https://publisher.example/story", html_body)
        self.assertIn("https://publisher.example/story", text_body)
        self.assertIn("Daily IT/ICT knowledge", text_body)
        self.assertIn("Technical insights", html_body)
        self.assertIn("Technical insights", text_body)


if __name__ == "__main__":
    unittest.main()
