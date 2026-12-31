import unittest
from link_lens import analyze
class LinkLensTests(unittest.TestCase):
    def test_regular_https(self):
        self.assertEqual(analyze("https://example.com")["risk_score"],0)
    def test_http(self):
        self.assertIn("no_https",{x["code"] for x in analyze("http://example.com")["findings"]})
    def test_at_symbol(self):
        self.assertIn("at_symbol",{x["code"] for x in analyze("https://trusted.example@attacker.invalid")["findings"]})
    def test_shortener(self):
        self.assertIn("shortener",{x["code"] for x in analyze("https://bit.ly/abc")["findings"]})
if __name__=="__main__": unittest.main()
