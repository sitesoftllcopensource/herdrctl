"""Pinned diagram installer and passive SVG output checks."""
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('diagrams', Path(__file__).resolve().parents[1] / 'scripts/diagrams.py')
diagrams = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diagrams)


class DiagramTests(unittest.TestCase):
    def test_corrupt_download_rejected_before_cache_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / 'cache'
            with patch.object(diagrams, 'CACHE', cache), patch.object(diagrams.platform, 'system', return_value='Linux'), patch.object(diagrams.platform, 'machine', return_value='x86_64'), patch.object(diagrams.urllib.request, 'urlopen', return_value=io.BytesIO(b'corrupt')):
                with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                    diagrams.install({'url': 'https://example.invalid/d2', 'archive_sha256': '0' * 64})
            self.assertFalse(cache.exists())

    def test_svg_rejects_external_or_active_content(self):
        for content in ('<script/>', '<image href="https://example.invalid/a.png"/>',
                        '<a href="https://example.invalid"/>', '<foreignObject/>'):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'bad.svg'
                path.write_text('<svg xmlns="http://www.w3.org/2000/svg">' + content + '</svg>')
                with self.assertRaises(ValueError):
                    diagrams.validate_svg(path)

    def test_svg_accepts_embedded_font_and_internal_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'good.svg'
            path.write_text('<svg xmlns="http://www.w3.org/2000/svg"><style>@font-face{src:url(data:font/woff2;base64,AA==)}</style><use href="#node"/></svg>')
            diagrams.validate_svg(path)

    def test_svg_requires_visible_scope_and_title(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'scope.svg'
            path.write_text('<svg xmlns="http://www.w3.org/2000/svg"><text>Architecture</text></svg>')
            with self.assertRaisesRegex(ValueError, 'Missing rendered title/status'):
                diagrams.validate_svg(path, ('Architecture', 'PROPOSED target'))
