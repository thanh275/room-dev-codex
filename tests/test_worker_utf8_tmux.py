from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import devroom_tmux


class SafeLaunchEnvironmentTests(unittest.TestCase):
    def test_locale_is_utf8_for_unset_c_and_non_utf8_inputs(self) -> None:
        locale_cases = {
            "unset": {},
            "c": {"LANG": "C", "LC_ALL": "C", "LC_CTYPE": "C"},
            "non_utf8": {
                "LANG": "en_US.UTF-8",
                "LC_ALL": "C",
                "LC_CTYPE": "en_US.ISO8859-1",
            },
        }

        for name, locale in locale_cases.items():
            with self.subTest(name=name):
                with mock.patch.dict(
                    os.environ,
                    {"PATH": "/usr/bin:/bin", "ROOM_TEST_VALUE": name, **locale},
                    clear=True,
                ):
                    env = devroom_tmux._safe_launch_environment()

                self.assertEqual(env["LANG"], "C.UTF-8")
                self.assertEqual(env["LC_ALL"], "C.UTF-8")
                self.assertEqual(env["LC_CTYPE"], "C.UTF-8")
                self.assertEqual(env["ROOM_TEST_VALUE"], name)

    def test_launch_environment_keeps_secrets_and_tmux_state_private(self) -> None:
        inherited = {
            "PATH": "/usr/bin:/bin",
            "OPENAI_API_KEY": "private-openai",
            "DEEPSEEK_TOKEN": "private-deepseek",
            "CUSTOM_SECRET": "private-custom",
            "AWS_ACCESS_KEY_ID": "private-aws",
            "CODEX_HOME": "/private/codex-home",
            "TMUX": "/private/default,1,0",
            "TMUX_PANE": "%1",
            "TMUX_TMPDIR": "/private/tmux",
        }

        with mock.patch.dict(os.environ, inherited, clear=True):
            env = devroom_tmux._safe_launch_environment()

        for name in (
            "OPENAI_API_KEY",
            "DEEPSEEK_TOKEN",
            "CUSTOM_SECRET",
            "AWS_ACCESS_KEY_ID",
            "CODEX_HOME",
            "TMUX",
            "TMUX_PANE",
            "TMUX_TMPDIR",
        ):
            self.assertNotIn(name, env)

    def test_tmux_command_arguments_remain_exact(self) -> None:
        self.assertEqual(
            devroom_tmux.tmux_argv(
                Path("/private/tmux"),
                Path("/private/socket"),
                "attach-session",
                "-t",
                "=worker-session",
            ),
            [
                "/private/tmux",
                "-S",
                "/private/socket",
                "-f",
                "/dev/null",
                "attach-session",
                "-t",
                "=worker-session",
            ],
        )


if __name__ == "__main__":
    unittest.main()
