"""Open-tracking image markup (no DB)."""

from __future__ import annotations

import os
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "apps" / "campaign_console"))

from mailer import render  # noqa: E402

URL = "https://console.example.com/o/abc.gif"


class TestOpenPixel(unittest.TestCase):
    def test_placed_right_after_body_tag(self) -> None:
        out = render.insert_open_pixel('<html><BODY class="x"><p>Hi</p></BODY></html>', URL)
        self.assertIn(f'<BODY class="x"><img src="{URL}"', out)
        self.assertEqual(out.count(URL), 1)

    def test_skips_body_inside_outlook_comment(self) -> None:
        html = '<!--[if mso]><body class="mso"><![endif]--><!--[if !mso]><!--><body><!--<![endif]--><p>Hi</p></body>'
        self.assertIn(f'<!--[if !mso]><!--><body><img src="{URL}"', render.insert_open_pixel(html, URL))

    def test_html_without_body(self) -> None:
        self.assertTrue(render.insert_open_pixel("<p>Hi</p>", URL).startswith("<p>Hi</p><img"))

    def test_only_added_when_requested(self) -> None:
        self.assertNotIn("<img", render.render_for_recipient("<body>Hi</body>", "A", "B", "t"))
        self.assertNotIn("<img", render.render_for_test("<body>Hi</body>"))

    def test_url_needs_base_and_token(self) -> None:
        with mock.patch.dict(os.environ, {"TRACKING_BASE_URL": "https://console.example.com/"}):
            self.assertEqual(render.build_open_pixel_url("abc"), URL)
            self.assertIsNone(render.build_open_pixel_url(None))
        with mock.patch.dict(os.environ, {"TRACKING_BASE_URL": ""}):
            self.assertIsNone(render.build_open_pixel_url("abc"))


if __name__ == "__main__":
    unittest.main()
