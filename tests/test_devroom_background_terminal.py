from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import devroom


class BackgroundTerminalTests(unittest.TestCase):
    def test_launches_with_background_flag_and_matches_exact_tty(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            script = folder / "identify.applescript"
            receipt = folder / "tui-terminal-launch.json"
            command_file = receipt.with_suffix(".command")
            tty_file = receipt.with_suffix(".tty")
            expected_args = [
                ["/usr/bin/open", "-g", "-b", "com.apple.Terminal", str(command_file)],
                ["/usr/bin/osascript", str(script), "/dev/ttys015", "QA's title"],
            ]
            run_shell = subprocess.run

            def run(argv, **_kwargs):
                if argv == expected_args[0]:
                    self.assertTrue(command_file.stat().st_mode & 0o100)
                    source = command_file.read_text()
                    title_command = next(line for line in source.splitlines() if line.startswith("printf "))
                    result = run_shell(["/bin/sh", "-c", title_command], capture_output=True, check=True)
                    self.assertEqual(result.stdout, b"\x1b]0;QA's title\x07")
                    self.assertLess(source.index(title_command), source.index("/usr/bin/tty"))
                    self.assertIn("\nexec /usr/bin/true\n", source)
                    tty_file.write_text("/dev/ttys015\n")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "85|/dev/ttys015", "")

            with patch.object(devroom.subprocess, "run", side_effect=run) as run:
                result = devroom._open_background_terminal(
                    script, receipt, "/usr/bin/true", "QA's title",
                )
            self.assertEqual(result.stdout, "85|/dev/ttys015")
            self.assertEqual([call.args[0] for call in run.call_args_list], expected_args)

    def test_background_receipt_requires_launch_title_as_well_as_recyclable_tty(self):
        script = Path(__file__).resolve().parents[1] / "scripts/devroom_terminal_background.applescript"
        source = script.read_text()
        self.assertLess(source.index("contains windowTitle"),
                        source.index("tty of candidateTab) is taskTTY"))
        self.assertIn("count matches) is greater than 1", source)

    def test_open_failure_does_not_try_a_foreground_command(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            with patch.object(devroom.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
                result = devroom._open_background_terminal(
                    folder / "identify.applescript", folder / "receipt.json", "/usr/bin/true", "QA title",
                )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][:2], ["/usr/bin/open", "-g"])
