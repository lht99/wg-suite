"""A version from the Controller beside the one in the image."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import program
import release
import suite

RECIPE = b'FROM python:3.12-slim\nRUN apt-get update\nCOPY app/ /app/\n'


class Gone(Exception):
    pass


def package(version, dockerfile=RECIPE, **more):
    files = {'Dockerfile': dockerfile, 'compose.yml': b'x', 'app/common/version.py': b"VERSION = '%s'\n" % version.encode(), 'app/common/program.py': b'', 'app/launch.py': b'print(1)\n', **more}
    return release.pack(sorted(files.items()))


class ProgramTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / 'image/release').mkdir(parents=True)
        (self.root / 'image/release/Dockerfile').write_bytes(RECIPE.replace(b'COPY', b'# a note\nCOPY'))
        self.started = []

        def execve(exe, args, env):
            self.started.append((Path(args[-1]), env))
            raise Gone
        for item in (patch.object(suite, 'ROOT', self.root / 'state'), patch.object(release, 'APP', self.root / 'image'), patch.object(release, 'VERSION', '98'), patch.object(release.newer, '__defaults__', ('98',)),
                     patch.object(program.os, 'execve', execve), patch.dict(os.environ), patch('builtins.print')):
            item.start()
            self.addCleanup(item.stop)
        os.environ.pop(program.IMAGE, None)
        (self.root / 'state').mkdir()

    def start(self):
        """What the image does when the container starts: the version that runs."""
        self.started.clear()
        try:
            program.enter()
        except Gone:
            path, env = self.started[0]
            self.assertEqual(env[program.IMAGE], str(self.root / 'image/launch.py'))
            return path.parents[1].name
        return 'image'

    def test_runs_and_is_confirmed(self):
        self.assertEqual(self.start(), 'image')
        program.stage('99', package('99'))
        self.assertEqual(self.start(), 'v99')
        program.confirm()
        self.assertEqual([self.start() for _ in range(4)], ['v99'] * 4)

    def test_a_version_that_keeps_stopping_is_left(self):
        program.stage('99', package('99'))
        self.start(), program.confirm()
        program.stage('100', package('100'))
        self.assertEqual([self.start() for _ in range(4)], ['v100', 'v100', 'v99', 'v99'])
        self.assertIn('tự quay về bản 99', program.failure('100'))
        self.assertFalse((program.place() / 'v100').exists())

    def test_damaged_files_and_a_newer_image(self):
        program.stage('99', package('99'))
        self.start(), program.confirm()
        (program.place() / 'v99/app/launch.py').write_text('changed')
        self.assertEqual(self.start(), 'image')
        self.assertIn('hỏng', program.failure('99'))
        program.stage('99', package('99'))
        with patch.object(release.newer, '__defaults__', ('99',)):
            self.assertEqual(self.start(), 'image')
        self.assertFalse((program.place() / 'v99').exists())

    def test_back_to_the_image_by_hand(self):
        program.stage('99', package('99'))
        self.start(), program.confirm(), program.to_image()
        self.assertTrue(program.asked())
        self.assertFalse(program.asked())
        self.assertEqual(self.start(), 'image')

    def test_refused_packages(self):
        for version, content in (('99', package('98')), ('99', package('99', RECIPE + b'RUN pip install other\n')), ('99', package('99', **{'app/../../x.py': b''})),
                                 ('99', package('99', **{'etc/passwd': b''})), ('../9', package('99'))):
            with self.assertRaises(ValueError):
                program.stage(version, content)
        with self.assertRaises(SyntaxError):
            program.stage('99', package('99', **{'app/bad.py': b'def'}))
        self.assertEqual(self.start(), 'image')
        (self.root / 'image/config.json').write_text('{}')
        self.assertIn('image', program.possible())


if __name__ == '__main__':
    unittest.main()
