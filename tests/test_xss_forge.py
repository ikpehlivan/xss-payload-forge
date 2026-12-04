import os
import sys
import unittest
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import xss_forge as X

M = "xtest1"


def payloads(ctx):
    return [p for p, _ in X.payloads_for(ctx, M)]


class ContextBreakouts(unittest.TestCase):
    def test_every_context_runs_the_call(self):
        for ctx in X.CONTEXTS:
            ps = payloads(ctx)
            self.assertTrue(ps, "no payloads for %s" % ctx)
            self.assertTrue(all(("alert('%s')" % M) in p for p in ps),
                            "a %s payload lost the call" % ctx)

    def test_double_attr_breaks_out(self):
        ps = payloads("attr_double")
        self.assertTrue(any(p.startswith('">') for p in ps))
        self.assertTrue(any('" on' in p for p in ps))

    def test_single_attr_breaks_out(self):
        self.assertTrue(any(p.startswith("'>") for p in payloads("attr_single")))

    def test_js_string_closes_quote(self):
        self.assertTrue(any(p.startswith('";') for p in payloads("js_string_double")))
        self.assertTrue(any(p.startswith("';") for p in payloads("js_string_single")))

    def test_js_contexts_offer_script_breakout(self):
        self.assertTrue(any("</script>" in p for p in payloads("js_string_double")))

    def test_url_context_uses_js_scheme(self):
        self.assertTrue(any(p.startswith("javascript:") for p in payloads("url")))

    def test_comment_context_closes_comment(self):
        self.assertTrue(all(p.startswith("-->") for p in payloads("comment")))


class Transforms(unittest.TestCase):
    def test_url_encoding_roundtrips(self):
        p = payloads("html")[0]
        self.assertEqual(unquote(X.enc_url(p)), p)

    def test_double_url_roundtrips(self):
        p = payloads("html")[0]
        self.assertEqual(unquote(unquote(X.enc_url_double(p))), p)

    def test_html_entities_encodes_specials(self):
        out = X.enc_html_entities("<svg>")
        self.assertIn("&#x3c;", out)
        self.assertNotIn("<", out)

    def test_mix_case_keeps_alert_and_marker_intact(self):
        for _ in range(50):
            out = X.mix_case("<svg onload=alert('%s')>" % M)
            self.assertIn("alert('%s')" % M, out, "mix_case corrupted the JS: %s" % out)

    def test_mix_case_actually_varies_tag(self):
        X.random.seed(1)
        variants = {X.mix_case("<svg onload=x>") for _ in range(20)}
        self.assertGreater(len(variants), 1)


class Generate(unittest.TestCase):
    def test_marker_is_fixed_when_given(self):
        items = X.generate(("html",), M, [])
        self.assertTrue(all(M in it["payload"] for it in items))

    def test_transform_adds_rows(self):
        plain = X.generate(("html",), M, [])
        with_t = X.generate(("html",), M, ["url"])
        self.assertGreater(len(with_t), len(plain))

    def test_polyglot_contains_call(self):
        self.assertIn("alert('%s')" % M, X.polyglot(M))

    def test_main_all_contexts_smoke(self):
        rc = X.main(["-c", "all", "-m", M, "--json"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
