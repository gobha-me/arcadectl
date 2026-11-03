#!/usr/bin/env python3
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0
"""Check repository-local Markdown destinations without making network requests."""

import argparse
import html
import re
import sys
import unicodedata
from bisect import bisect_right
from pathlib import Path
from urllib.parse import unquote, urlsplit

REFERENCE = re.compile(r'^ {0,3}\[[^\]]+\]:\s*(?:<([^>]+)>|(\S+))', re.MULTILINE)
HEADING = re.compile(r'^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$')
HTML_ID = re.compile(r'<[^>]+\b(?:id|name)=["\']([^"\']+)["\']', re.IGNORECASE)
HTML_LINK = re.compile(r'<[^>]+\b(?:href|src)=["\']([^"\']+)["\']', re.IGNORECASE)


def visible_lines(text):
    """Ignore fenced/indented examples and comments; preserve source line numbers."""
    fence, width, fence_quotes, fence_indent, comment = '', 0, 0, 0, False
    paragraph = False
    for number, line in enumerate(text.splitlines(), 1):
        # Blockquotes are containers: their contents can include headings,
        # fenced examples, and further blockquotes.
        quote_depth = 0
        while True:
            quote = re.match(r'^ {0,3}>[ \t]?', line)
            if not quote:
                break
            line = line[quote.end():]
            quote_depth += 1
        if fence and (quote_depth < fence_quotes or (
                fence_indent and line.strip() and
                len(line) - len(line.lstrip(' ')) < fence_indent)):
            fence = ''  # A fenced block cannot outlive its container.
        item = re.match(r'^ {0,3}(?:[-+*]|[0-9]+[.)])[ \t]+', line) if not fence else None
        item_indent = item.end() if item else 0
        if item:
            line = line[item_indent:]
        elif fence_indent and fence:
            line = line[fence_indent:]
        stripped = line.lstrip(' ')
        marker = re.match(r'(`{3,}|~{3,})', stripped) if len(line) - len(stripped) <= 3 else None
        if fence:
            if marker and marker[0][0] == fence and len(marker[0]) >= width and not stripped[len(marker[0]):].strip():
                fence = ''
            yield number, ''
            continue
        if marker:
            fence, width, fence_quotes = marker[0][0], len(marker[0]), quote_depth
            fence_indent = item_indent
            paragraph = False
            yield number, ''
            continue
        if line.startswith(('    ', '\t')) and not paragraph:
            yield number, ''
            continue
        result = ''
        while line:
            if comment:
                end = line.find('-->')
                if end < 0:
                    line = ''
                else:
                    comment, line = False, line[end + 3:]
            else:
                start = line.find('<!--')
                if start < 0:
                    result += line
                    line = ''
                else:
                    result += line[:start]
                    comment, line = True, line[start + 4:]
        paragraph = bool(result.strip())
        yield number, result


def destination(line, start):
    """Read a destination with balanced parentheses or angle-bracket quoting."""
    rest = line[start:].lstrip()
    if rest.startswith('<'):
        end = rest.find('>')
        return rest[1:end] if end >= 0 else None
    depth, result, escaped = 0, '', False
    for char in rest:
        if escaped:
            result += char
            escaped = False
        elif char == '\\':
            escaped = True
        elif char == '(':
            depth += 1
            result += char
        elif char == ')':
            if depth == 0:
                return result
            depth -= 1
            result += char
        elif char.isspace() and depth == 0:
            return result
        else:
            result += char
    return None


def slug(text):
    text = re.sub(r'<[^>]*>', '', html.unescape(text)).lower().replace('`', '')
    text = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', text)
    return ''.join('-' if char.isspace() else char for char in text
                   if char.isspace() or char in '-_' or unicodedata.category(char)[0] in 'LN')


def hide_code(prose):
    """Hide code span contents while preserving offsets and newlines."""
    return re.sub(r'(`+)(.*?)\1(?!`)',
                  lambda match: re.sub(r'[^\n]', ' ', match[0]), prose, flags=re.DOTALL)


def paragraph_links(lines):
    """Scan joined prose with balanced labels and retain source locations."""
    prose = '\n'.join(line for _, line in lines)
    offsets, offset = [], 0
    for _, line in lines:
        offsets.append(offset)
        offset += len(line) + 1
    # Preserve offsets and newlines when hiding code spans, including wrapped
    # spans. Matching delimiter widths allow literal backticks inside code.
    prose = hide_code(prose)
    found = [(match.start(), match[1] or match[2])
             for match in REFERENCE.finditer(prose)]
    labels, position = [], 0
    while position < len(prose):
        char = prose[position]
        if char == '\\':
            position += 2
            continue
        if char == '[':
            labels.append(position)
        elif char == ']' and labels:
            start = labels.pop()
            if prose[position + 1:position + 2] == '(':
                target = destination(prose, position + 2)
                if target is not None:
                    found.append((start, target))
        position += 1
    found.extend((match.start(), match[1]) for match in HTML_LINK.finditer(prose))
    return [(lines[bisect_right(offsets, start) - 1][0], target)
            for start, target in sorted(found)]


def parse_document(text):
    links, anchors, used = [], set(), set()
    heading_lines, paragraph = [], []
    visible = list(visible_lines(text))
    anchors.update(HTML_ID.findall(hide_code('\n'.join(line for _, line in visible))))
    for number, line in visible:
        heading = HEADING.match(line)
        heading_text = heading[1] if heading else None
        if heading_text is None and re.fullmatch(r' {0,3}(?:=+|-+)\s*', line) and heading_lines:
            heading_text = ' '.join(heading_lines)
        if heading_text is not None:
            base, suffix = slug(heading_text), 0
            anchor = base
            while anchor in used:
                suffix += 1
                anchor = f'{base}-{suffix}'
            used.add(anchor)
            anchors.add(anchor)
        if heading_text is not None or not line.strip():
            heading_lines = []
        else:
            heading_lines.append(line.strip())
        if line.strip():
            paragraph.append((number, line))
        elif paragraph:
            links.extend(paragraph_links(paragraph))
            paragraph = []
    if paragraph:
        links.extend(paragraph_links(paragraph))
    return links, anchors


def check(root):
    root = Path(root).resolve()
    documents, issues = {}, []
    for path in sorted(root.rglob('*.md')):
        if any(part in {'.git', 'node_modules', 'vendor'} for part in path.relative_to(root).parts):
            continue
        relative = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            issues.append((relative, 1, 'unsafe document path'))
            continue
        try:
            documents[path.resolve()] = parse_document(path.read_text(encoding='utf-8'))
        except (OSError, UnicodeError):
            issues.append((relative, 1, 'unreadable Markdown document'))
    if not documents:
        return [('.', 1, 'no Markdown documents found')]
    for document, (links, _) in documents.items():
        for line, raw in links:
            try:
                target = urlsplit(html.unescape(raw))
            except ValueError:
                issues.append((document.relative_to(root).as_posix(), line, 'invalid link destination'))
                continue
            if target.scheme or target.netloc:
                continue  # External links are deliberately never fetched.
            relative = document.relative_to(root).as_posix()
            decoded = unquote(target.path)
            if '\x00' in decoded or decoded.startswith('/'):
                issues.append((relative, line, 'invalid repository-relative destination'))
                continue
            candidate = (document.parent / decoded).resolve() if decoded else document
            if not candidate.is_relative_to(root):
                issues.append((relative, line, 'destination escapes repository'))
                continue
            if not candidate.exists():
                issues.append((relative, line, 'missing local destination'))
                continue
            if candidate.is_dir() and target.fragment:
                candidate /= 'README.md'
            if target.fragment and candidate.suffix.lower() == '.md':
                parsed = documents.get(candidate)
                if parsed is None or unquote(target.fragment) not in parsed[1]:
                    issues.append((relative, line, 'missing Markdown anchor'))
    return issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    issues = check(args.root)
    for path, line, reason in issues:
        # Report location/category only, never arbitrary destination text.
        print(f'{path!r}:{line}: {reason}', file=sys.stderr)
    if issues:
        return 1
    print('Repository-local documentation links passed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
