import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import process_cnnvd
import remote_pav
import transform_cnnvd_xml


class TestRemotePav(unittest.TestCase):
    def test_same_input_output_is_rejected_without_truncating(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "same.xml"
            original = b"<cnnvd><x>1</x><PAV>drop</PAV></cnnvd>"
            path.write_bytes(original)
            self.assertFalse(remote_pav.remove_pav(str(path), str(path)))
            self.assertEqual(path.read_bytes(), original)

    def test_unclosed_pav_fails_and_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "bad.xml"
            dst = Path(d) / "out.xml"
            src.write_bytes(b"<cnnvd><x>1</x><PAV>unclosed")
            dst.write_bytes(b"old-output")
            self.assertFalse(remote_pav.remove_pav(str(src), str(dst)))
            self.assertEqual(dst.read_bytes(), b"old-output")
            self.assertFalse(any(p.name.startswith(".pav-") for p in Path(d).iterdir()))

    def test_pav_tags_split_across_chunks_are_removed(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "in.xml"
            dst = Path(d) / "out.xml"
            src.write_bytes(b"<r>A<PAV>drop</PAV>B</r>")
            ok, count = remote_pav.remove_pav_with_count(
                str(src), str(dst), chunk_size=3
            )
            self.assertTrue(ok)
            self.assertEqual(count, 1)
            self.assertEqual(dst.read_bytes(), b"<r>AB</r>")


class TestTransformCnnvdXml(unittest.TestCase):
    def test_comments_are_preserved_without_crashing(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "in.xml"
            dst = Path(d) / "out.xml"
            src.write_text(
                '<?xml version="1.0"?>\n'
                '<cnnvd xmlns="urn:test" date="2026-07-27">\n'
                '  <cnnvd_items>\n'
                '    <cnnvd_id>CNNVD-1</cnnvd_id>\n'
                '    <!-- keep comment -->\n'
                '    <cve_id>CVE-2026-1000</cve_id>\n'
                '    <severity><technicalseverity>高危</technicalseverity>'
                '<overallseverity>严重</overallseverity></severity>\n'
                '    <vuln_type>类型</vuln_type>\n'
                '  </cnnvd_items>\n'
                '</cnnvd>\n',
                encoding="utf-8",
            )
            self.assertEqual(transform_cnnvd_xml.transform_xml(src, dst, "1.0"), 1)
            out = dst.read_text(encoding="utf-8")
            self.assertIn("keep comment", out)
            self.assertIn("vuln-id", out)
            self.assertIn("other-id", out)
            self.assertIn("cve-id", out)
            self.assertIn(">严重<", out)

    def test_process_pipeline_does_not_delete_preexisting_no_pav_file(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "sample.xml"
            out = root / "out.xml"
            preexisting = root / "sample_no_pav.xml"
            src.write_text(
                '<cnnvd date="2026-07-27"><cnnvd_items>'
                '<cnnvd_id>CNNVD-1</cnnvd_id><PAV>drop</PAV>'
                '</cnnvd_items></cnnvd>',
                encoding="utf-8",
            )
            preexisting.write_bytes(b"keep-me")
            with contextlib.redirect_stdout(io.StringIO()):
                rc = process_cnnvd.process_pipeline(src, out, "1.0")
            self.assertEqual(rc, 0)
            self.assertEqual(preexisting.read_bytes(), b"keep-me")
            self.assertIn("vuln-id", out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
