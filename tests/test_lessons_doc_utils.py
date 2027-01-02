"""Unit tests for ``read_lessons_file`` in ``lessons_doc_utils``.

Locks the spawn-time injection contract:
  * Empty / missing path returns ''.
  * Empty file returns ''.
  * Populated file returns a directive naming the file, never its body.
  * The directive routes each new rule to the index or one relevant skill.
  * Defensive read_text OSError branches degrade to '' (logged / silent).
"""

from __future__ import annotations

import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from agent_core_lib.helpers.lessons_doc_utils import (
    SHARED_SKILLS_DIRECTORY_ENV,
    read_lessons_file,
    shared_skill_edit_path,
    shared_skills_access_path,
)


class SharedSkillEditPathTests(unittest.TestCase):
    def test_only_existing_markdown_edits_inside_the_configured_skills_are_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            index = root / 'lessons.md'
            skills = root / 'skills'
            nested = skills / 'data'
            nested.mkdir(parents=True)
            skill = nested / 'pipeline.md'
            skill.write_text('A durable rule.', encoding='utf-8')
            outside = root / 'other.md'
            outside.write_text('Outside.', encoding='utf-8')
            config = skills / 'config.json'
            config.touch()
            directory = skills / 'folder.md'
            directory.mkdir()
            self.assertEqual(shared_skill_edit_path('Edit', {'file_path': str(skill)}, str(index)), str(skill))
            for tool, payload, index_path in (
                ('Write', {'file_path': str(skill)}, str(index)),
                ('Bash', {'command': f'cat {skill}'}, str(index)),
                ('Edit', {'file_path': str(skill)}, ''),
                ('Edit', None, str(index)),
                ('Edit', {}, str(index)),
                ('Edit', {'file_path': str(skill), 'path': str(outside)}, str(index)),
                ('Edit', {'file_path': 'skills/data/pipeline.md'}, str(index)),
                ('Edit', {'file_path': str(outside)}, str(index)),
                ('Edit', {'file_path': str(skills / '..' / outside.name)}, str(index)),
                ('Edit', {'file_path': str(config)}, str(index)),
                ('Edit', {'file_path': str(directory)}, str(index)),
                ('Edit', {'file_path': str(skills / 'missing.md')}, str(index)),
            ):
                with self.subTest(tool=tool, payload=payload, index_path=index_path):
                    self.assertEqual(shared_skill_edit_path(tool, payload, index_path), '')

    def test_rejects_redirected_files_and_skill_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            index = root / 'lessons.md'
            skills = root / 'skills'
            skills.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            document = outside / 'rules.md'
            document.touch()
            alias = skills / 'alias.md'
            try:
                alias.symlink_to(document)
            except OSError as exc:
                self.skipTest(f'Cannot create symlinks: {exc}')
            self.assertEqual(shared_skill_edit_path('Edit', {'file_path': str(alias)}, str(index)), '')
            alias.unlink()
            skills.rmdir()
            skills.symlink_to(outside, target_is_directory=True)
            self.assertEqual(
                shared_skill_edit_path('Edit', {'file_path': str(skills / document.name)}, str(index)), '',
            )


class ReadLessonsFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_dir = Path(self._tmp.name)

    def _write(self, content: str) -> Path:
        path = self.tmp_dir / 'lessons.md'
        path.write_text(content, encoding='utf-8')
        return path

    def test_empty_path_returns_empty(self) -> None:
        self.assertEqual(read_lessons_file(''), '')
        self.assertEqual(read_lessons_file('   '), '')

    def test_missing_file_returns_empty_silently(self) -> None:
        # Deliberately silent — lessons are optional. A missing file
        # is the normal "no lessons yet" case.
        self.assertEqual(
            read_lessons_file(str(self.tmp_dir / 'never-exists.md')),
            '',
        )

    def test_empty_file_returns_empty(self) -> None:
        path = self._write('')
        self.assertEqual(read_lessons_file(str(path)), '')

    def test_only_timestamp_header_returns_empty(self) -> None:
        path = self._write(
            '<!-- last_compacted: 2026-05-04T12:00:00+00:00 -->\n',
        )
        self.assertEqual(read_lessons_file(str(path)), '')

    def test_populated_file_returns_a_DIRECTIVE_not_the_body(self) -> None:
        # The lessons text is no longer pasted into the prompt. It used to be
        # (capped at 50K), and on Windows that pushed the spawn command line
        # to ~37.6K against a 32,767 limit — the CLI never started:
        # "[WinError 206] The filename or extension is too long".
        path = self._write(
            '<!-- last_compacted: 2026-05-04T12:00:00+00:00 -->\n\n'
            '- always use logger\n'
            '- never use print\n',
        )
        result = read_lessons_file(str(path))
        # Points at the file...
        self.assertIn(str(path), result)
        self.assertIn('Read tool', result)
        # ...and does NOT carry its contents.
        self.assertNotIn('- always use logger', result)
        self.assertNotIn('- never use print', result)
        self.assertNotIn('last_compacted', result)

    def test_the_prompt_stays_small_however_big_the_lessons_get(self) -> None:
        # The property that actually fixes the bug: prompt size no longer
        # tracks the lessons file, so it cannot grow back into the
        # command-line limit. The old cap merely deferred it — and silently
        # dropped everything past 50K.
        # Two DIFFERENT files: ``read_lessons_file`` caches per path+mtime, so
        # rewriting one in the same tick could serve a stale render and make
        # this pass for the wrong reason.
        small_path = self.tmp_dir / 'small.md'
        small_path.write_text('- one lesson\n', encoding='utf-8')
        huge_path = self.tmp_dir / 'huge.md'
        huge_path.write_text('- ' + ('x' * 2_000_000) + '\n', encoding='utf-8')

        small = read_lessons_file(str(small_path))
        huge = read_lessons_file(str(huge_path))

        self.assertLess(len(huge), 4_000)
        self.assertLess(abs(len(huge) - len(small)), 100)
        self.assertIn('about 2000.0 KB', huge)
        self.assertNotIn('consecutive chunks', huge)
        self.assertNotIn('OVER its size budget', huge)

    def test_read_the_index_then_only_relevant_skills(self) -> None:
        path = self._write('- a rule\n')
        result = read_lessons_file(str(path))
        self.assertIn('BEFORE YOUR FIRST OTHER TOOL CALL', result)
        self.assertIn('file — all of it', result)
        self.assertIn(str(path.parent / 'skills'), result)
        self.assertIn('rows in the index table match the task', result)
        self.assertIn('Never read the whole folder', result)
        self.assertIn('about 0.0 KB', result)

    def test_override_updates_the_cached_prompt_and_the_edit_boundary(self) -> None:
        index = self._write('<!-- skills-index -->\n# Skills index\n')
        default_skill = index.parent / 'skills' / 'rule.md'
        shared_skill = index.parent / 'custom-skills' / 'rule.md'
        for skill in (default_skill, shared_skill):
            skill.parent.mkdir()
            skill.touch()
        with patch.dict(os.environ, {SHARED_SKILLS_DIRECTORY_ENV: ''}):
            self.assertIn(str(default_skill.parent), read_lessons_file(str(index)))
            self.assertEqual(
                shared_skill_edit_path('Edit', {'file_path': str(default_skill)}, str(index)),
                str(default_skill),
            )
        with patch.dict(os.environ, {SHARED_SKILLS_DIRECTORY_ENV: str(shared_skill.parent)}):
            prompt = read_lessons_file(str(index))
            self.assertIn(str(shared_skill.parent), prompt)
            self.assertNotIn(str(default_skill.parent), prompt)
            self.assertIn('Resolve the index\'s skills/ links from the skills folder named here', prompt)
            self.assertEqual(
                shared_skill_edit_path('Edit', {'file_path': str(shared_skill)}, str(index)),
                str(shared_skill),
            )
            self.assertEqual(
                shared_skill_edit_path('Edit', {'file_path': str(default_skill)}, str(index)), '',
            )

    def test_record_a_rule_once_and_keep_each_file_focused(self) -> None:
        result = read_lessons_file(str(self._write('- a rule\n')))
        for instruction in (
            'Record each durable rule once, in the skill file for its area',
            'only if every task needs it',
            'front matter and add a row to the lessons.md table',
            'Grep lessons.md and the whole skills folder',
            'Edit at most once per file per task, near the end',
            'Re-read each existing file immediately before editing it',
            'keep lessons.md a short index and each skill focused',
            'Merge or cut rather than grow',
            'NEVER run git',
            '(see "Secrets at boot" in skills/admin-backend.md)',
        ):
            self.assertIn(instruction, result)

    def test_a_marked_index_routes_shared_rules_to_the_conventions_skill(self) -> None:
        path = self._write('<!-- skills-index -->\n# Skills index\n')

        result = read_lessons_file(str(path))

        self.assertIn('every task needs in the shared conventions skill', result)
        self.assertIn('Edit lessons.md only to keep the skills index up to date', result)
        self.assertNotIn('Put a rule in lessons.md', result)
        self.assertIn('Project Overview', result)
        self.assertIn('<product>-product.md', result)
        self.assertIn('Preserve manual rules', result)
        self.assertIn('In writable tasks only', result)
        self.assertNotIn('Project Overview', read_lessons_file(str(self._write('legacy rules\n'))))

    def test_unreadable_file_logs_and_returns_empty(self) -> None:
        # Path points at a directory — stat OK but not a regular file.
        logger = MagicMock(spec=logging.Logger)
        result = read_lessons_file(str(self.tmp_dir), logger=logger)
        self.assertEqual(result, '')

    def test_unreadable_file_without_logger_returns_empty_silently(self) -> None:
        # No logger plumbed in — an unreadable path must still degrade
        # to '' instead of bubbling the OSError. Lessons are optional
        # observability, not a correctness gate.
        result = read_lessons_file(str(self.tmp_dir))
        self.assertEqual(result, '')


class ReadLessonsFileDefensiveBranchTests(unittest.TestCase):
    """``read_text`` raising OSError on a path that passes ``is_file``."""

    def test_read_text_oserror_without_logger_returns_empty(self) -> None:
        with patch(
            'pathlib.Path.read_text',
            side_effect=OSError('boom'),
        ), patch(
            'pathlib.Path.is_file',
            return_value=True,
        ), patch(
            'pathlib.Path.stat',
        ):
            result = read_lessons_file('/tmp/does-not-matter.md')
        self.assertEqual(result, '')

    def test_read_text_oserror_with_logger_warns_and_returns_empty(self) -> None:
        logger = logging.getLogger('test_lessons_doc_utils')
        with patch(
            'pathlib.Path.read_text',
            side_effect=OSError('boom'),
        ), patch(
            'pathlib.Path.is_file',
            return_value=True,
        ), patch(
            'pathlib.Path.stat',
        ), patch.object(logger, 'warning') as mock_warning:
            result = read_lessons_file(
                '/tmp/does-not-matter.md', logger=logger,
            )
        self.assertEqual(result, '')
        mock_warning.assert_called_once()


if __name__ == '__main__':
    unittest.main()


class SharedSkillsAccessPathTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.skills = self.root / 'skills'
        self.skills.mkdir()
        self.index = str(self.root / 'lessons.md')
        environment = patch.dict(os.environ, {SHARED_SKILLS_DIRECTORY_ENV: str(self.skills)})
        environment.start()
        self.addCleanup(environment.stop)

    def _access(self, tool, payload):
        return shared_skills_access_path(tool, payload, self.index)

    def test_reading_editing_and_creating_need_no_approval(self) -> None:
        new_file = str(self.skills / 'new' / 'topic.md')
        for tool, payload in (
            ('Write', {'file_path': new_file, 'content': 'x'}),
            ('Read', {'file_path': new_file}),
            ('Edit', {'file_path': new_file, 'old_string': 'a', 'new_string': 'b'}),
            ('Grep', {'path': str(self.skills), 'pattern': 'x', '-i': True}),
            ('Glob', {'path': str(self.skills), 'pattern': '**/*.md'}),
        ):
            with self.subTest(tool=tool):
                self.assertTrue(self._access(tool, payload))

    def test_everything_else_still_asks(self) -> None:
        inside = str(self.skills / 'a.md')
        for tool, payload in (
            ('Write', {'file_path': str(self.root / 'outside.md'), 'content': 'x'}),
            ('Write', {'file_path': str(self.skills / '..' / 'outside.md'), 'content': 'x'}),
            ('Write', {'file_path': str(self.skills / '.git' / 'hooks' / 'pre-commit'), 'content': 'x'}),
            ('Write', {'file_path': str(self.skills), 'content': 'x'}),
            ('Write', {'file_path': 'skills/a.md', 'content': 'x'}),
            ('Read', {'file_path': inside, 'other_path': '/etc/passwd'}),
            ('Glob', {'path': str(self.skills), 'pattern': '/etc/*'}),
            ('Glob', {'path': str(self.skills), 'pattern': '../*'}),
            ('Bash', {'command': f'cat {inside}'}),
        ):
            with self.subTest(tool=tool, payload=payload):
                self.assertEqual(self._access(tool, payload), '')
        self.assertEqual(shared_skills_access_path('Read', {'file_path': inside}, ''), '')

    @unittest.skipIf(os.name == 'nt', 'symlinks need a privilege on Windows')
    def test_a_link_leading_out_of_the_folder_still_asks(self) -> None:
        (self.skills / 'away').symlink_to(self.root, target_is_directory=True)
        payload = {'file_path': str(self.skills / 'away' / 'x.md'), 'content': 'x'}
        self.assertEqual(self._access('Write', payload), '')
