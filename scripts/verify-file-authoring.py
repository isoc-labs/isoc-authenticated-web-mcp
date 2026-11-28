#!/usr/bin/env python3
"""Independent document consumer: insert the client-acquired PNG without transforming it."""
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from PIL import Image
from docx import Document
from docx.shared import Inches as DocxInches
from pptx import Presentation
from pptx.util import Inches as PptxInches

def sha(data):
    return hashlib.sha256(data).hexdigest()

def run(source, expected_sha, output):
    assert len(expected_sha) == 64 and all(c in "0123456789abcdef" for c in expected_sha)
    original = source.read_bytes()
    assert sha(original) == expected_sha, "client-acquired file digest mismatch"
    with Image.open(source) as image:
        dimensions = image.size
        assert image.format == "PNG"
        image.verify()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    doc_path = output / "original-image.docx"
    slide_path = output / "original-image.pptx"
    doc = Document()
    doc.add_heading("Original image delivery verification", level=1)
    doc.add_paragraph("SHA-256: " + expected_sha)
    doc.add_picture(str(source), width=DocxInches(5.5))
    doc.save(doc_path)
    presentation = Presentation()
    slide = presentation.slides.add_slide(presentation.slide_layouts[6])
    slide.shapes.add_picture(str(source), PptxInches(0.5), PptxInches(0.5), width=PptxInches(8))
    presentation.save(slide_path)
    records = {}
    for path, prefix in [(doc_path, "word/media/"), (slide_path, "ppt/media/")]:
        with ZipFile(path) as archive:
            assert archive.testzip() is None
            media = [n for n in archive.namelist() if n.startswith(prefix) and not n.endswith("/")]
            assert len(media) == 1, media
            data = archive.read(media[0])
            assert data == original and sha(data) == expected_sha, "document changed source bytes"
            records[path.name] = {"media": media[0], "sha256": sha(data), "bytes": len(data)}
    assert len(Document(doc_path).inline_shapes) == 1
    assert len(Presentation(slide_path).slides[0].shapes) == 1
    report = {"status":"PASS","input_sha256":expected_sha,"input_bytes":len(original),
              "original_dimensions":dimensions,"document_media":records}
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("source",type=Path)
    p.add_argument("expected_sha")
    p.add_argument("output",type=Path)
    a=p.parse_args()
    run(a.source,a.expected_sha,a.output)
