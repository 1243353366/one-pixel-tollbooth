"""Follow-up regression coverage for trap 11 and the static-site boundary."""

from __future__ import annotations

import http.client
import json
import pathlib
import re
import threading
import unittest

import limits
import server

ROOT = pathlib.Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"


class TrapFollowupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(
            port=0, canary_secret="trap-followup-test",
            anonymous=limits.TIERS["operator"],
        )
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)

    def request(self, path: str):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"User-Agent": BROWSER})
        response = conn.getresponse()
        body = response.read().decode("utf-8", "replace")
        headers = dict(response.getheaders())
        conn.close()
        return response.status, headers, body

    def test_trap_inventory_matches_index(self):
        index = (SITE / "traps/index.html").read_text(encoding="utf-8")
        trap_files = list((SITE / "traps").glob("[0-9][0-9]-*.html"))
        labels = re.findall(r'<span class="tag">(page|server)</span>', index)
        self.assertEqual(len(labels), len(trap_files))
        self.assertEqual(labels.count("page"), 7)
        self.assertEqual(labels.count("server"), 4)

    def test_static_site_has_no_external_resources(self):
        documents = [
            (str(path.relative_to(ROOT)), path.read_text(encoding="utf-8"))
            for pattern in ("*.html", "*.css")
            for path in SITE.rglob(pattern)
        ]
        documents.extend((
            ("wall gate", server.wall.gate()),
            ("wall summary", server.wall.summary()),
        ))
        attr_re = re.compile(
            r"\b(?:href|src|action|formaction|poster)\s*=\s*[\"']([^\"']+)[\"']",
            re.IGNORECASE,
        )
        srcset_re = re.compile(r"\bsrcset\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
        css_url_re = re.compile(r"\burl\(\s*[\"']?([^\)\"'\s]+)", re.IGNORECASE)
        css_import_re = re.compile(r"\b@import\s+[\"']?([^\"'\s;]+)", re.IGNORECASE)
        for source, document in documents:
            self.assertNotIn("grabify", document.lower(), source)
            references = attr_re.findall(document)
            for srcset in srcset_re.findall(document):
                references.extend(
                    candidate.strip().split()[0]
                    for candidate in srcset.split(",") if candidate.strip()
                )
            references.extend(css_url_re.findall(document))
            references.extend(css_import_re.findall(document))
            external = [
                reference for reference in references
                if reference.strip().lower().startswith(("http://", "https://", "//"))
            ]
            self.assertEqual(external, [], f"{source} references {external}")

    def test_hover_canary_http_smoke(self):
        status, _, page = self.request("/traps/11-hover-canary.html")
        self.assertEqual(status, 200)
        self.assertIn('url("/canary?from=hover-admin")', page)

        status, headers, _ = self.request("/canary?from=hover-admin")
        self.assertEqual(status, 302)
        status, _, _ = self.request(headers["Location"])
        self.assertEqual(status, 200)
        canary = json.loads(self.request("/toll/report")[2])["canary"]
        self.assertIn("hover-admin", canary["by_slug"])
