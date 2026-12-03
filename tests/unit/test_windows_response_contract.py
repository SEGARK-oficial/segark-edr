"""Pure contract tests; no database, environment file or shared-store fixtures are loaded."""

import unittest

from openedr.actions import (
    agent_payload,
    platform_payload_error,
    supported_on,
    validate_payload,
)
from openedr.windows_response import safe_path


class WindowsResponseContract(unittest.TestCase):
    def test_old_agents_stay_gated_and_filetime_keeps_every_digit(self):
        for kind in ("KillProcess", "DeleteFile", "UploadFile", "DownloadFile"):
            self.assertFalse(supported_on("windows", "CORE", kind, {}))
            self.assertTrue(
                supported_on(
                    "windows", "CORE", kind, {"schema": "1", "responseV1": "true"}
                )
            )
        payload, _, _ = validate_payload(
            "CORE",
            "KillProcess",
            {"pid": 321, "startTime": "134373918314159265", "dryRun": True},
        )
        self.assertEqual(payload["startTime"], "134373918314159265")
        self.assertIsNone(
            platform_payload_error("windows", "CORE", "KillProcess", payload)
        )
        self.assertIsNotNone(
            platform_payload_error("linux", "CORE", "KillProcess", payload)
        )
        self.assertFalse(supported_on("windows", "LiveTerminal", "LiveTerminal", {}))
        self.assertTrue(
            supported_on(
                "windows",
                "LiveTerminal",
                "LiveTerminal",
                {"schema": "1", "liveTerminal": "true"},
            )
        )

    def test_file_paths_match_platform_and_preserve_the_linux_contract(self):
        for path in (r"C:\Temp\x.bin", r"D:\Users\ana\Downloads\x.exe"):
            self.assertTrue(safe_path(path, delete=True))
            payload, _, _ = validate_payload(
                "CORE", "DeleteFile", {"path": path, "sha256": "a" * 64, "dryRun": True}
            )
            self.assertIsNone(
                platform_payload_error("windows", "CORE", "DeleteFile", payload)
            )
            self.assertIsNotNone(
                platform_payload_error("linux", "CORE", "DeleteFile", payload)
            )
        payload, _, _ = validate_payload(
            "CORE", "DeleteFile", {"path": "/tmp/x", "dryRun": True}
        )
        self.assertIsNone(
            platform_payload_error("linux", "CORE", "DeleteFile", payload)
        )
        self.assertIsNotNone(
            platform_payload_error("windows", "CORE", "DeleteFile", payload)
        )
        for path in (
            r"C:\Temp\..\x",
            r"C:\Temp\NUL.txt",
            r"C:\Windows\System32\x",
            r"C:\ProgramData\Myproj\x",
            r"C:\ProgramData\sensor-spl\x",
            r"C:\ProgramData\sensor-spl-quarantine\x",
            r"C:\Program Files\sensor-spl\sensor-agentd.exe",
            r"C:\Temp\x:stream",
            r"C:\PROGRA~1\x",
            r"\\server\share\x",
        ):
            self.assertFalse(safe_path(path, delete=True), path)

    def test_upload_url_is_internal_and_does_not_remove_path_checks(self):
        payload = agent_payload(
            "CORE",
            "UploadFile",
            {
                "sourcePath": r"C:\Temp\x",
                "url": "https://gateway/files/" + "a" * 43 + "?Expires=1900000000",
                "maxSizeBytes": 1024,
            },
        )
        self.assertEqual(payload["sourcePath"], r"C:\Temp\x")
        self.assertIsNotNone(
            platform_payload_error(
                "windows",
                "CORE",
                "UploadFile",
                {**payload, "maxSizeBytes": 65 * 1024 * 1024},
            )
        )

    def test_windows_download_is_api_only_bounded_and_does_not_execute(self):
        payload, _, _ = validate_payload(
            "CORE",
            "DownloadFile",
            {
                "url": "https://gateway/pkg/sample?Expires=1900000000",
                "destinationPath": r"C:\Temp\sample.bin",
                "sha256": "a" * 64,
                "sizeBytes": 123,
            },
        )
        self.assertIsNone(
            platform_payload_error("windows", "CORE", "DownloadFile", payload)
        )
        self.assertIsNotNone(
            platform_payload_error("linux", "CORE", "DownloadFile", payload)
        )
        self.assertIsNotNone(
            platform_payload_error(
                "windows", "CORE", "DownloadFile", {**payload, "executable": True}
            )
        )
        self.assertIsNotNone(
            platform_payload_error(
                "windows",
                "CORE",
                "DownloadFile",
                {**payload, "sizeBytes": 65 * 1024 * 1024},
            )
        )

    def test_yara_pack_delivery_needs_windows_engine_abi_2(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch

        from openedr import av_content

        pack = SimpleNamespace(
            sha256="a" * 64, channel="signatures", size=1000, min_engine=1, sequence=7
        )
        with (
            tempfile.NamedTemporaryFile() as file,
            patch.object(av_content, "content_file", return_value=Path(file.name)),
            patch.object(
                av_content,
                "_content_names",
                return_value=("scripts/example.yar", "feeds/NOTICE-feeds.txt"),
            ),
        ):
            self.assertFalse(av_content.compatible(pack, "windows-x86_64", 1))
            self.assertTrue(av_content.compatible(pack, "windows-x86_64", 2))
            self.assertTrue(av_content.compatible(pack, "x86_64", 1))
            self.assertEqual(av_content.pick([pack], 1, target="windows-x86_64"), {})
            self.assertEqual(
                av_content.pick([pack], 2, target="windows-x86_64"),
                {"signatures": pack},
            )


if __name__ == "__main__":
    unittest.main()
