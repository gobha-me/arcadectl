# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name('check-doc-links.py')
SPEC = importlib.util.spec_from_file_location('doc_links', SCRIPT)
LINKS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINKS)


class DocumentationLinkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def test_paths_anchors_duplicates_and_supported_links(self):
        self.write('README.md', '# Home\n[guide](docs/guide.md#hello-api)\n[folder](docs/)\n')
        self.write('docs/README.md', '# Docs\n')
        self.write('docs/guide.md', '''# Hello, `API`!
## Hello, API!
## Über Größe
Setext section
==============
<a id="stable"></a>
[same](#hello-api)
[duplicate](#hello-api-1)
[unicode](#%C3%BCber-gr%C3%B6%C3%9Fe)
[setext](#setext-section)
[explicit](#stable)
[parent](../README.md#home)
[query](../README.md?view=1#home)
[nested](nested(a).md)
[escaped](nested\\(a\\).md)
[space](<space document.md>)
![image](icon.svg)
<a href="../README.md#home">home</a>
<img src="icon.svg">
[reference]: ../README.md#home "title"
[home][reference]
''')
        self.write('docs/nested(a).md', '# Nested\n')
        self.write('docs/space document.md', '# Space\n')
        self.write('docs/icon.svg', '<svg/>')
        self.assertEqual(LINKS.check(self.root), [])

    def test_missing_file_anchor_image_and_reference_are_failures(self):
        self.write('README.md', '''# Home
[missing](absent.md)
[anchor](#absent)
![image](absent.svg)
[reference]: absent-reference.md
''')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 2, 'missing local destination'),
            ('README.md', 3, 'missing Markdown anchor'),
            ('README.md', 4, 'missing local destination'),
            ('README.md', 5, 'missing local destination'),
        ])
        self.write('absent.md', '# Exists\n')
        self.write('absent.svg', '<svg/>')
        self.write('absent-reference.md', '# Exists\n')
        self.assertEqual(LINKS.check(self.root), [('README.md', 3, 'missing Markdown anchor')])

    def test_examples_comments_and_external_urls_are_not_fetched(self):
        self.write('README.md', '''# Home
`[code](absent.md)`
``[code with ` in it](absent.md)``
```markdown
[fenced](absent.md)
# Not a heading
```
~~~
[tilde](absent.md)
~~~
    [indented](absent.md)
<!-- [comment](absent.md)
[comment continuation](absent.md) -->
[https](https://example.invalid/absent.md)
[mail](mailto:nobody@example.invalid)
[protocol-relative](//example.invalid/absent.md)
''')
        self.assertEqual(LINKS.check(self.root), [])

    def test_code_block_cannot_create_a_setext_anchor(self):
        self.write('README.md', '''Paragraph
```
example
```
---
[wrong](#paragraph)
''')
        self.assertEqual(LINKS.check(self.root), [('README.md', 6, 'missing Markdown anchor')])

    def test_repository_escapes_and_symlinks_are_refused(self):
        self.write('README.md', '[outside](../PRIVATE-DOC-CANARY.md)\n[root](/README.md)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 1, 'destination escapes repository'),
            ('README.md', 2, 'invalid repository-relative destination'),
        ])
        with tempfile.TemporaryDirectory() as outside:
            secret = Path(outside) / 'PRIVATE-DOC-CANARY.md'
            secret.write_text('PRIVATE-DOC-CANARY', encoding='utf-8')
            (self.root / 'linked.md').symlink_to(secret)
            self.write('README.md', '[outside](linked.md)\n')
            issues = LINKS.check(self.root)
            self.assertIn(('linked.md', 1, 'unsafe document path'), issues)
            self.assertIn(('README.md', 1, 'destination escapes repository'), issues)

    def test_cli_exit_status_reports_locations_without_destinations(self):
        self.write('README.md', '[broken](PRIVATE-DOC-CANARY.md)\n')
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--root', str(self.root)], text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("'README.md':1: missing local destination", result.stderr)
        self.assertNotIn('PRIVATE-DOC-CANARY', result.stdout + result.stderr)
        self.write('PRIVATE-DOC-CANARY.md', '# Exists\n')
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--root', str(self.root)], text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertIn('documentation links passed', result.stdout)

    def test_empty_tree_does_not_silently_pass(self):
        self.assertEqual(LINKS.check(self.root), [('.', 1, 'no Markdown documents found')])


class WrappedDocumentationLinkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def assert_repaired(self, source, issues, targets):
        self.write('README.md', source)
        self.assertEqual(LINKS.check(self.root), issues)
        for name, content in targets.items():
            self.write(name, content)
        self.assertEqual(LINKS.check(self.root), [])

    def test_finding_1_multiline_destination(self):
        self.assert_repaired(
            '[broken](\nmissing.md\n)\n',
            [('README.md', 1, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_finding_1_multiline_angle_destination(self):
        self.assert_repaired(
            '[broken](\n<missing document.md>\n)\n',
            [('README.md', 1, 'missing local destination')],
            {'missing document.md': '# Target\n'},
        )

    def test_finding_1_multiline_balanced_and_escaped_parentheses(self):
        self.assert_repaired(
            '[balanced](\nnested(a(b)).md\n)\n'
            '[escaped](\nescaped\\(a\\).md\n)\n',
            [('README.md', 1, 'missing local destination'),
             ('README.md', 4, 'missing local destination')],
            {'nested(a(b)).md': '# Target\n', 'escaped(a).md': '# Target\n'},
        )

    def test_finding_2_wrapped_text_physical_line(self):
        self.assert_repaired(
            'Unrelated paragraph.\n\n[installation\nguide](missing.md)\n',
            [('README.md', 3, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_finding_2_wrapped_text_and_destination(self):
        self.assert_repaired(
            '[installation\nguide](\nmissing.md\n)\n',
            [('README.md', 1, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_finding_2_escaped_openers_closers_and_literal_backslashes(self):
        self.assert_repaired(
            '\\[ignored](never-opened.md)\n'
            '[escaped\\]\nclosing bracket](closing.md)\n'
            '\\\\[literal\nbackslash](literal.md)\n',
            [('README.md', 2, 'missing local destination'),
             ('README.md', 4, 'missing local destination')],
            {'closing.md': '# Target\n', 'literal.md': '# Target\n'},
        )

    def test_finding_3_badge_missing_outer_destination(self):
        self.write('img.svg', '<svg/>')
        self.assert_repaired(
            '[![b](img.svg)](missing.md)\n',
            [('README.md', 1, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_finding_3_wrapped_badge_missing_inner_destination(self):
        self.write('target.md', '# Target\n')
        self.assert_repaired(
            '[![badge\nimage](missing.svg)](target.md)\n',
            [('README.md', 1, 'missing local destination')],
            {'missing.svg': '<svg/>'},
        )

    def test_finding_3_wrapped_badge_both_destinations_missing(self):
        self.write('README.md', '[![badge\nimage](missing.svg)](missing.md)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 1, 'missing local destination'),
            ('README.md', 1, 'missing local destination'),
        ])
        self.write('missing.svg', '<svg/>')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 1, 'missing local destination'),
        ])
        self.write('missing.md', '# Target\n')
        self.assertEqual(LINKS.check(self.root), [])

    def test_finding_4_continued_reference_definition(self):
        self.assert_repaired(
            '[guide]:\n  missing.md\n\n[installation][guide]\n',
            [('README.md', 1, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_finding_4_reference_angle_destination_title_and_later_definition(self):
        self.write('present.md', '# Present\n')
        self.assert_repaired(
            'Introduction.\n\n[earlier]: present.md\n\n'
            '[guide]:\n  <missing document.md>\n  "Optional title"\n\n'
            '[installation][guide]\n',
            [('README.md', 5, 'missing local destination')],
            {'missing document.md': '# Target\n'},
        )

    def test_finding_4_wrapped_reference_label_and_separate_paragraphs(self):
        self.assert_repaired(
            '[installation\nguide]:\n  missing.md\n\n'
            '[installation][installation\nguide]\n\n'
            '[unfinished\n\nlabel](never-a-link.md)\n',
            [('README.md', 1, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_finding_5_quoted_atx_nested_and_setext_headings(self):
        source = (
            '> # Quoted\n\n[quoted](#quoted)\n\n'
            '> > ## Nested\n\n[nested](#nested)\n\n'
            '> Quoted Setext\n> =============\n\n[setext](#quoted-setext)\n'
        )
        self.write('README.md', source)
        self.assertEqual(LINKS.check(self.root), [])
        self.write('README.md', source + '[absent](#absent)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 13, 'missing Markdown anchor'),
        ])
        self.write('README.md', source + '[absent](#absent)\n\n> # Absent\n')
        self.assertEqual(LINKS.check(self.root), [])

    def test_finding_5_duplicate_headings_inside_and_outside_quotes(self):
        source = (
            '# Repeat\n> # Repeat\n> > ## Repeat\n## Repeat\n\n'
            '[first](#repeat)\n[second](#repeat-1)\n'
            '[third](#repeat-2)\n[fourth](#repeat-3)\n'
        )
        self.write('README.md', source)
        self.assertEqual(LINKS.check(self.root), [])
        self.write('README.md', source + '[fifth](#repeat-4)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 10, 'missing Markdown anchor'),
        ])
        self.write('README.md', source + '[fifth](#repeat-4)\n\n> # Repeat\n')
        self.assertEqual(LINKS.check(self.root), [])

    def test_finding_5_quoted_examples_create_neither_links_nor_headings(self):
        source = (
            '> ```markdown\n> # Fenced Ghost\n> [ignored](fenced-missing.md)\n> ```\n\n'
            '>     # Indented Ghost\n>     [ignored](indented-missing.md)\n\n'
            '> # Real\n\n[real](#real)\n'
            '[fenced](#fenced-ghost)\n[indented](#indented-ghost)\n'
        )
        self.write('README.md', source)
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 12, 'missing Markdown anchor'),
            ('README.md', 13, 'missing Markdown anchor'),
        ])
        self.write('README.md', source + '\n# Fenced Ghost\n# Indented Ghost\n')
        self.assertEqual(LINKS.check(self.root), [])

    def test_wrapped_inline_code_and_lines_after_ignored_blocks(self):
        self.assert_repaired(
            '`[inline](inline-ghost.md)\n[continued](continued-ghost.md)`\n\n'
            '``[wide ` delimiter](wide-ghost.md)\n[continued](wide-next-ghost.md)``\n\n'
            '```md\n[fenced](fenced-ghost.md)\n```\n'
            '<!-- comment\n[hidden](comment-ghost.md)\n-->\n'
            '    [indented](indented-ghost.md)\n\n'
            '[real\nlink](missing.md)\n',
            [('README.md', 15, 'missing local destination')],
            {'missing.md': '# Target\n'},
        )

    def test_html_destinations_anchors_and_code_comment_controls(self):
        self.write('existing.md', '# Present\n')
        self.assert_repaired(
            '<a href="absent.md">link</a>\n<img src="absent.svg">\n'
            '<a href="existing.md#absent">anchor</a>\n\n'
            '`<a href="inline-ghost.md">ignored</a>`\n'
            '```html\n<img src="fenced-ghost.svg">\n```\n'
            '    <a href="indented-ghost.md">ignored</a>\n'
            '<!-- <img src="comment-ghost.svg">\n'
            '<a href="comment-next-ghost.md">ignored</a> -->\n',
            [('README.md', 1, 'missing local destination'),
             ('README.md', 2, 'missing local destination'),
             ('README.md', 3, 'missing Markdown anchor')],
            {'absent.md': '# Target\n', 'absent.svg': '<svg/>',
             'existing.md': '# Present\n# Absent\n'},
        )

    def test_directory_fragment_readme_mapping_and_absent_readme(self):
        self.write('docs/README.md', '# Present\n')
        self.write('README.md', '[directory](docs/#absent)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 1, 'missing Markdown anchor'),
        ])
        self.write('README.md', '[directory](docs/#present)\n')
        self.assertEqual(LINKS.check(self.root), [])
        (self.root / 'empty').mkdir()
        self.write('README.md', '[directory](empty/#present)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 1, 'missing Markdown anchor'),
        ])
        self.write('empty/README.md', '# Present\n')
        self.assertEqual(LINKS.check(self.root), [])

    def test_cli_wrapped_links_report_exact_locations_and_sanitize_targets(self):
        self.write('README.md', 'Paragraph.\n\n[wrapped\nlink](PRIVATE-DOC-CANARY.md)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 3, 'missing local destination'),
        ])
        result = subprocess.run(
            [sys.executable, '-B', str(SCRIPT), '--root', str(self.root)],
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, "'README.md':3: missing local destination\n")
        self.write('PRIVATE-DOC-CANARY.md', '# Target\n')
        self.assertEqual(LINKS.check(self.root), [])
        result = subprocess.run(
            [sys.executable, '-B', str(SCRIPT), '--root', str(self.root)],
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, '')
        self.assertEqual(result.stdout, 'Repository-local documentation links passed.\n')

    def test_verify_generated_requires_documentation_before_generators(self):
        makefile = Path(__file__).resolve().parent.parent / 'Makefile'
        rules = [line for line in makefile.read_text(encoding='utf-8').splitlines()
                 if line.startswith('verify-generated:')]
        self.assertEqual(len(rules), 1)
        prerequisites = rules[0].partition(':')[2].split()
        self.assertIn('verify-doc-links', prerequisites)
        # Reuse the real dependency edge, but replace build recipes with a
        # sentinel and the real CLI. No repository generators are invoked.
        fixture = self.write('fixture.mk', '\n'.join([
            '.PHONY: verify-generated verify-doc-links',
            rules[0],
            'verify-generated:',
            '\t@echo generator >> events',
            'verify-doc-links:',
            '\t@echo docs >> events',
            '\t@"$(PYTHON)" -B "$(CHECKER)" --root .',
            '',
        ]))
        self.write('README.md', '[broken](missing.md)\n')
        self.assertEqual(LINKS.check(self.root), [
            ('README.md', 1, 'missing local destination'),
        ])
        command = ['make', '-j1', '-f', str(fixture), 'verify-generated',
                   f'PYTHON={sys.executable}', f'CHECKER={SCRIPT}']
        # This fixture owns its scheduler. An enclosing make's jobserver is
        # unrelated and its descriptors are not inherited by subprocess.run.
        environment = {name: value for name, value in os.environ.items()
                       if name not in {'MAKEFLAGS', 'MFLAGS', 'GNUMAKEFLAGS'}}
        result = subprocess.run(command, cwd=self.root, env=environment, text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("'README.md':1: missing local destination", result.stderr)
        self.assertEqual((self.root / 'events').read_text(encoding='utf-8'), 'docs\n')
        self.write('missing.md', '# Target\n')
        self.assertEqual(LINKS.check(self.root), [])
        (self.root / 'events').unlink()
        result = subprocess.run(command, cwd=self.root, env=environment, text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, '')
        self.assertEqual((self.root / 'events').read_text(encoding='utf-8'), 'docs\ngenerator\n')


class ReviewContainerTests(unittest.TestCase):
    def test_quote_fence_ends_with_container(self):
        links, anchors = LINKS.parse_document('> ```\n> [example](ignored.md)\n\n[broken](absent.md)\n')
        self.assertEqual(links, [(4, 'absent.md')])
        self.assertEqual(anchors, set())

    def test_list_fence_hides_examples_and_ends_with_container(self):
        links, anchors = LINKS.parse_document('- ```\n  [example](ignored.md)\n\n[broken](absent.md)\n')
        self.assertEqual(links, [(4, 'absent.md')])
        self.assertEqual(anchors, set())

    def test_indented_destination_continues_paragraph(self):
        links, _ = LINKS.parse_document('[broken](\n    absent.md\n)\n')
        self.assertEqual(links, [(1, 'absent.md')])
        links, _ = LINKS.parse_document('\n    [example](ignored.md)\n')
        self.assertEqual(links, [])

    def test_code_span_cannot_define_html_anchor(self):
        links, anchors = LINKS.parse_document('`<a id="ghost"></a>`\n\n[broken](#ghost)\n')
        self.assertEqual(links, [(3, '#ghost')])
        self.assertNotIn('ghost', anchors)
        _, anchors = LINKS.parse_document('<a id="real"></a>\n')
        self.assertIn('real', anchors)

    def test_multiline_setext_heading_uses_entire_paragraph(self):
        _, anchors = LINKS.parse_document('Install\nand recover\n===========\n')
        self.assertEqual(anchors, {'install-and-recover'})

    def test_html_and_angle_destinations_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'README.md').write_text(
                '[angle](<absent.md>)\n<a href="absent.md">html</a>\n'
                '<img src="absent.md">\n[folder](docs/#missing)\n', encoding='utf-8')
            (root / 'docs').mkdir()
            (root / 'docs/README.md').write_text('# Present\n', encoding='utf-8')
            self.assertEqual(LINKS.check(root), [
                ('README.md', 1, 'missing local destination'),
                ('README.md', 2, 'missing local destination'),
                ('README.md', 3, 'missing local destination'),
                ('README.md', 4, 'missing Markdown anchor'),
            ])
            (root / 'absent.md').write_text('# Target\n', encoding='utf-8')
            (root / 'docs/README.md').write_text('# Missing\n', encoding='utf-8')
            self.assertEqual(LINKS.check(root), [])


if __name__ == '__main__':
    unittest.main()
