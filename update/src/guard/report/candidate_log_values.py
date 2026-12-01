"""Escaped bounded log-value display; source digests never confer trust."""
from html import escape
from html.parser import HTMLParser
import json


def render_values(rows):
    document = ['<!doctype html><html><head><meta charset="utf-8"><title>Log value evidence</title></head>',
        '<body><p>Untrusted correlation values; candidate evidence only.</p><table><tbody>']
    for row in rows:
        document.append('<tr>')
        for value in (row['case'], row['rid_hmac_sha256'], row['value']):
            document.append('<td><code>' + escape(json.dumps(value, ensure_ascii=True)) + '</code></td>')
        document.append('</tr>')
    document.append('</tbody></table></body></html>')
    return '\n'.join(document)


class _Display(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self.row, self.cell, self.invalid = [], None, None, False

    def handle_starttag(self, tag, attrs):
        if attrs != ([('charset', 'utf-8')] if tag == 'meta' else []):
            self.invalid = True
        if tag not in {'html', 'head', 'meta', 'title', 'body', 'p', 'table', 'tbody', 'tr', 'td', 'code'}:
            self.invalid = True
        if tag == 'tr':
            if self.row is not None: self.invalid = True
            self.row = []
        elif tag == 'td':
            if self.row is None or self.cell is not None: self.invalid = True
            self.cell = ''

    def handle_data(self, data):
        if self.cell is not None: self.cell += data

    def handle_endtag(self, tag):
        if tag == 'td':
            if self.row is None or self.cell is None:
                self.invalid = True
            else:
                self.row.append(self.cell)
            self.cell = None
        elif tag == 'tr':
            if self.row is None or self.cell is not None: self.invalid = True
            self.rows.append(self.row)
            self.row = None


def verify_values(document, rows):
    try:
        if document != render_values(rows): return False
        parser = _Display()
        parser.feed(document)
        parser.close()
        expected = [[json.dumps(row[key], ensure_ascii=True) for key in ('case', 'rid_hmac_sha256', 'value')]
                    for row in rows]
        return not parser.invalid and parser.row is None and parser.cell is None and parser.rows == expected
    except (KeyError, TypeError, ValueError):
        return False
