"""S6 child: extract plain text from document bytes on stdin; one JSON line on stdout. Runs under `python -I` inside a job object (one process,
512 MB, killed on timeout) started only by broker_launch.Launcher.parse. Standalone: no ultron imports, no file access, no network use.
argv: kind (pdf|docx|xlsx), then os.pathsep-joined site-packages dirs from the broker (the base interpreter does not know the venv)."""
import io
import json
import sys

PDF_PAGES, SHEETS, ROWS, OUT_CHARS = 50, 10, 2000, 20000   # 20000 x 6 bytes (escaped) stays under the broker 256 KB output cap


def _pdf(data):
    from pypdf import PdfReader
    r = PdfReader(io.BytesIO(data), strict=False)
    if r.is_encrypted:
        return None, "E_DOC_ENCRYPTED", False
    pages = r.pages
    return "\n".join((pages[i].extract_text() or "") for i in range(min(len(pages), PDF_PAGES))), None, len(pages) > PDF_PAGES


def _docx(data):
    import docx
    d = docx.Document(io.BytesIO(data))
    parts = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            parts.append("\t".join(c.text for c in row.cells))
    return "\n".join(parts), None, False


def _xlsx(data):
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    out = []
    for ws in wb.worksheets[:SHEETS]:
        out.append(f"[{ws.title}]")
        for row in ws.iter_rows(max_row=ROWS, values_only=True):
            out.append("\t".join("" if v is None else str(v) for v in row))
    return "\n".join(out), None, len(wb.worksheets) > SHEETS


def main() -> None:
    kind = sys.argv[1] if len(sys.argv) > 1 else ""
    for p in (sys.argv[2].split(";") if len(sys.argv) > 2 and sys.argv[2] else []):
        sys.path.append(p)
    data = sys.stdin.buffer.read()
    try:
        text, err, cut = {"pdf": _pdf, "docx": _docx, "xlsx": _xlsx}[kind](data)
        res = {"ok": False, "error": err} if err else {"ok": True, "text": text[:OUT_CHARS], "truncated": bool(cut) or len(text) > OUT_CHARS}
    except Exception:   # noqa: BLE001  any parser failure is one fixed code; no message text leaves the child
        res = {"ok": False, "error": "E_DOC_PARSE"}
    sys.stdout.write(json.dumps(res, ensure_ascii=True))


if __name__ == "__main__":
    main()
