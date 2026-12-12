import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


source = Path(__file__).resolve().parents[1] / "deploy/install/check_offline_images.py"
spec = importlib.util.spec_from_file_location("check_offline_images", source)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class OfflineInstallImagesTests(unittest.TestCase):
    endpoint = "unix:///run/containerd/containerd.sock"
    gateway = "serving-gateway:rt-reviewed"
    engine = "private.example/byul/engine@sha256:" + "a" * 64

    def test_checks_manifest_refs_through_only_the_selected_local_cri(self):
        args = ["--endpoint", self.endpoint, "--image", self.gateway, "--image", self.engine, "--image", self.gateway]
        with (
            patch.object(checker.subprocess, "run", side_effect=[subprocess.CompletedProcess([], 0)] * 2) as run,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(checker.main(args), 0)
        self.assertEqual([call.args[0][-2:] for call in run.call_args_list],
                         [["inspecti", self.gateway], ["inspecti", self.engine]])
        for call in run.call_args_list:
            self.assertEqual(call.args[0][:5], [
                "crictl", "--runtime-endpoint", self.endpoint, "--image-endpoint", self.endpoint,
            ])
            self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
        self.assertNotIn(self.engine, output.getvalue())

    def test_missing_image_or_broken_cri_never_report_ready(self):
        args = ["--endpoint", self.endpoint, "--image", self.gateway, "--image", self.engine]
        failures = [subprocess.CompletedProcess([], 1), subprocess.TimeoutExpired("crictl", 8), OSError()]
        for failure in failures:
            with (
                self.subTest(failure=failure),
                patch.object(checker.subprocess, "run", side_effect=[failure, subprocess.CompletedProcess([], 0)]),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(checker.main(args), 1)
                self.assertIn("이미지 1 | 미반입 또는 조회 실패", output.getvalue())
                self.assertIn("이미지 2 | 확인", output.getvalue())

    def test_nonlocal_endpoint_is_rejected_before_any_query(self):
        with (
            patch.object(checker.subprocess, "run") as run,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            checker.main(["--endpoint", "tcp://example.com:7777", "--image", self.gateway])
        run.assert_not_called()
