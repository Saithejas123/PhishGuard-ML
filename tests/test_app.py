import unittest
from fastapi.testclient import TestClient
from features import hostname,lexical,sanitized_text,observed_signals
from app import app

class PhishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.client=TestClient(app)
    def test_health(self):
        self.assertEqual(self.client.get("/api/health").json()["status"],"ready")
    def test_static(self):
        self.assertIn("PhishGuard",self.client.get("/").text)
        self.assertEqual(self.client.get("/static/app.js").status_code,200)
    def test_scan(self):
        r=self.client.post("/api/scan",json={"url":"https://docs.example.test/guide"})
        self.assertEqual(r.status_code,200,r.text)
        d=r.json();self.assertIn(d["classification"],["phishing-like","benign-like"])
        self.assertEqual(len(d["model_votes"]),4)
        self.assertEqual(d["base_models"],3)
        self.assertNotIn("https://docs.example.test/guide",r.text)
        self.assertIn("never establishes",d["disclaimer"])
    def test_invalid_schemes(self):
        for url in ["javascript:alert(1)","file:///tmp/test","ftp://example.test","https://","https://bad host.test","https://example.test:99999"]:
            with self.subTest(url=url):self.assertEqual(self.client.post("/api/scan",json={"url":url}).status_code,422)
    def test_no_sensitive_echo_on_validation(self):
        s="secret-string-example"
        r=self.client.post("/api/scan",json={"url":s*200})
        self.assertEqual(r.status_code,422); self.assertNotIn(s,r.text)
    def test_strip_query_value(self):
        s=sanitized_text("https://testuser:testpass@example.test/a?token=secret-value#private")
        for x in ["testuser","testpass","secret-value","private"]: self.assertNotIn(x,s)
        self.assertIn("token",s)
    def test_structural_flags(self):
        f=lexical("http://192.0.2.1:8080/abc")
        self.assertEqual(f["ip_host"],1);self.assertEqual(f["nonstandard_port"],1);self.assertEqual(f["http"],1)
    def test_idna(self):
        self.assertIn("xn--",hostname("https://café.test/path"))
    def test_batch(self):
        r=self.client.post("/api/batch",json={"urls":["https://example.test/guide","not-a-url"]})
        self.assertEqual(r.status_code,200);self.assertIn("result",r.json()["results"][0]);self.assertIn("error",r.json()["results"][1])
    def test_batch_limit(self):
        self.assertEqual(self.client.post("/api/batch",json={"urls":["https://example.test"]*101}).status_code,422)
    def test_group_disjoint(self):
        m=self.client.get("/api/metrics").json();self.assertEqual(m["group_overlap"],0);self.assertEqual(len(m["metrics"]),4)
        self.assertEqual(m["train_rows"]+m["test_rows"],m["rows"])
    def test_flags_no_fetch(self):
        self.assertIn("Uses unencrypted HTTP.",observed_signals("http://example.test"))
if __name__=="__main__": unittest.main()
