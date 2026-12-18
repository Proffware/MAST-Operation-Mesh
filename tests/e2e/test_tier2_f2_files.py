"""Tier 2 Boundary & Corner Case E2E tests for F2: File System Operations (Win & Linux)."""

from __future__ import annotations

import base64
import unittest
import uuid
from pathlib import Path

from tests.e2e.harness import ClusterConfig, MassCluster, create_unicode_sandbox, inspect_linux_contracts


class TestTier2F2Files(unittest.TestCase):
    """Boundary, negative, and corner cases for /node/action files.* actions."""

    cluster: MassCluster
    node_client: object

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t2-f2-node"))
        cls.cluster.start()
        cls.node_client = cls.cluster.create_node_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def _case_dir(self) -> Path:
        d = self.cluster.sandbox_dir / f"{self._testMethodName}_{uuid.uuid4().hex[:6]}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def test_f2_files_read_invalid_max_bytes_and_missing_path_400(self) -> None:
        case_dir = self._case_dir()
        sample = case_dir / "sample.txt"
        sample.write_text("hello", encoding="utf-8")

        for bad_params in (
            {},
            {"path": ""},
            {"path": str(sample), "max_bytes": 0},
            {"path": str(sample), "max_bytes": -5},
            {"path": str(sample), "max_bytes": "10"},
            {"path": str(sample), "max_bytes": True},
        ):
            with self.subTest(params=bad_params):
                resp = self.node_client.post_action("files.read", bad_params)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertFalse(data["ok"])
                self.assertEqual(data["exit_code"], -1)

    def test_f2_files_read_missing_file_and_directory_return_200_ok_false(self) -> None:
        case_dir = self._case_dir()
        missing = case_dir / "does_not_exist.txt"

        resp_missing = self.node_client.post_action("files.read", {"path": str(missing)})
        self.assertEqual(resp_missing.status, 200, resp_missing.text)
        miss_json = resp_missing.require_json()
        self.assertFalse(miss_json["ok"])
        self.assertEqual(miss_json["exit_code"], 1)

        resp_dir = self.node_client.post_action("files.read", {"path": str(case_dir)})
        self.assertEqual(resp_dir.status, 200, resp_dir.text)
        dir_json = resp_dir.require_json()
        self.assertFalse(dir_json["ok"])
        self.assertEqual(dir_json["exit_code"], 1)
        self.assertIn("directory", dir_json["error"].lower())

    def test_f2_files_read_truncation_and_binary_base64_fallback(self) -> None:
        case_dir = self._case_dir()
        text_file = case_dir / "truncate.txt"
        text_file.write_text("0123456789ABCDEF", encoding="utf-8")

        trunc_resp = self.node_client.post_action(
            "files.read",
            {"path": str(text_file), "max_bytes": 5},
        )
        self.assertEqual(trunc_resp.status, 200, trunc_resp.text)
        trunc_json = trunc_resp.require_json()
        self.assertTrue(trunc_json["ok"])
        self.assertEqual(trunc_json["output"], "01234")
        self.assertEqual(trunc_json["data"]["encoding"], "utf-8")
        self.assertEqual(trunc_json["data"]["bytes_read"], 5)
        self.assertEqual(trunc_json["data"]["total_size"], 16)
        self.assertTrue(trunc_json["data"]["truncated"])

        bin_file = case_dir / "binary.bin"
        raw_bytes = b"\x00\xff\xfe\x80\x01\x02"
        bin_file.write_bytes(raw_bytes)
        bin_resp = self.node_client.post_action("files.read", {"path": str(bin_file)})
        self.assertEqual(bin_resp.status, 200, bin_resp.text)
        bin_json = bin_resp.require_json()
        self.assertTrue(bin_json["ok"])
        self.assertEqual(bin_json["data"]["encoding"], "base64")
        self.assertEqual(base64.b64decode(bin_json["data"]["content_b64"]), raw_bytes)

    def test_f2_files_write_validation_empty_content_and_missing_parent(self) -> None:
        case_dir = self._case_dir()
        for bad_params in (
            {"path": ""},
            {"path": str(case_dir / "x.txt")},
            {"path": str(case_dir / "x.txt"), "content": 123},
            {"path": str(case_dir / "x.txt"), "content": "a", "append": "false"},
            {"path": str(case_dir / "x.txt"), "content": "a", "create_dirs": 1},
        ):
            with self.subTest(params=bad_params):
                resp = self.node_client.post_action("files.write", bad_params)
                self.assertEqual(resp.status, 400, resp.text)

        # Missing parent with create_dirs=false fails gracefully (200 ok=false)
        no_parent_target = case_dir / "missing_sub" / "file.txt"
        resp_no_parent = self.node_client.post_action(
            "files.write",
            {"path": str(no_parent_target), "content": "abc", "create_dirs": False},
        )
        self.assertEqual(resp_no_parent.status, 200, resp_no_parent.text)
        self.assertFalse(resp_no_parent.require_json()["ok"])
        self.assertFalse(no_parent_target.exists())

        # Empty string content is valid
        empty_target = case_dir / "empty.txt"
        resp_empty = self.node_client.post_action(
            "files.write",
            {"path": str(empty_target), "content": ""},
        )
        self.assertEqual(resp_empty.status, 200, resp_empty.text)
        empty_json = resp_empty.require_json()
        self.assertTrue(empty_json["ok"])
        self.assertEqual(empty_json["data"]["bytes_written"], 0)
        self.assertEqual(empty_target.read_text(encoding="utf-8"), "")

    def test_f2_unicode_sandbox_turkish_spaces_quotes_roundtrip(self) -> None:
        case_dir = self._case_dir()
        with create_unicode_sandbox(base_dir=case_dir) as sb:
            nested_target = sb.quote_dir / "alt klasör" / "yeni_'çğşüöıİ'.txt"
            payload = "Satır1: öüğşıç ÖÜĞŞİÇ\n"
            w_resp = self.node_client.post_action(
                "files.write",
                {"path": str(nested_target), "content": payload, "create_dirs": True},
            )
            self.assertEqual(w_resp.status, 200, w_resp.text)
            self.assertTrue(w_resp.require_json()["ok"], w_resp.text)

            a_resp = self.node_client.post_action(
                "files.write",
                {"path": str(nested_target), "content": "Satır2", "append": True},
            )
            self.assertEqual(a_resp.status, 200, a_resp.text)
            self.assertTrue(a_resp.require_json()["ok"])

            stat_resp = self.node_client.post_action("files.stat", {"path": str(nested_target)})
            self.assertEqual(stat_resp.status, 200, stat_resp.text)
            stat_data = stat_resp.require_json()["data"]
            self.assertTrue(stat_data["exists"])
            self.assertTrue(stat_data["is_file"])

            read_resp = self.node_client.post_action("files.read", {"path": str(nested_target)})
            self.assertEqual(read_resp.status, 200, read_resp.text)
            self.assertEqual(read_resp.require_json()["output"], payload + "Satır2")

            list_resp = self.node_client.post_action(
                "files.list",
                {"path": str(sb.turkish_dir), "recursive": True},
            )
            self.assertEqual(list_resp.status, 200, list_resp.text)
            list_json = list_resp.require_json()
            self.assertTrue(list_json["ok"])
            names = [e["name"] for e in list_json["data"]["entries"]]
            self.assertIn("örnek_veri.txt", names)
            self.assertIn("yeni_'çğşüöıİ'.txt", names)

    def test_f2_files_copy_and_move_conflicts_and_type_mismatch(self) -> None:
        case_dir = self._case_dir()
        src = case_dir / "src.txt"
        dst = case_dir / "dst.txt"
        src.write_text("source-v1", encoding="utf-8")
        dst.write_text("dest-keep", encoding="utf-8")

        # Missing source -> 200 ok=false
        miss_copy = self.node_client.post_action(
            "files.copy",
            {"source": str(case_dir / "no_src.txt"), "destination": str(dst)},
        )
        self.assertEqual(miss_copy.status, 200, miss_copy.text)
        self.assertFalse(miss_copy.require_json()["ok"])

        # overwrite=false conflict on copy and move
        copy_conflict = self.node_client.post_action(
            "files.copy",
            {"source": str(src), "destination": str(dst), "overwrite": False},
        )
        self.assertEqual(copy_conflict.status, 200, copy_conflict.text)
        self.assertFalse(copy_conflict.require_json()["ok"])
        self.assertIn("overwrite=false", copy_conflict.require_json()["error"])
        self.assertEqual(dst.read_text(encoding="utf-8"), "dest-keep")

        move_conflict = self.node_client.post_action(
            "files.move",
            {"source": str(src), "destination": str(dst), "overwrite": False},
        )
        self.assertEqual(move_conflict.status, 200, move_conflict.text)
        self.assertFalse(move_conflict.require_json()["ok"])
        self.assertTrue(src.is_file())
        self.assertEqual(dst.read_text(encoding="utf-8"), "dest-keep")

        # Moving a file onto a non-empty directory even with overwrite=true must refuse
        non_empty_dir = case_dir / "non_empty_dir"
        non_empty_dir.mkdir()
        inner = non_empty_dir / "keep.txt"
        inner.write_text("stay", encoding="utf-8")
        mismatch_move = self.node_client.post_action(
            "files.move",
            {"source": str(src), "destination": str(non_empty_dir), "overwrite": True},
        )
        self.assertEqual(mismatch_move.status, 200, mismatch_move.text)
        self.assertFalse(mismatch_move.require_json()["ok"])
        self.assertTrue(inner.is_file())

    def test_f2_files_delete_non_empty_dir_requires_recursive(self) -> None:
        case_dir = self._case_dir()
        target_dir = case_dir / "folder_with_child"
        target_dir.mkdir()
        child = target_dir / "child.txt"
        child.write_text("preserve me", encoding="utf-8")

        no_rec = self.node_client.post_action(
            "files.delete",
            {"path": str(target_dir), "recursive": False},
        )
        self.assertEqual(no_rec.status, 200, no_rec.text)
        self.assertFalse(no_rec.require_json()["ok"])
        self.assertEqual(no_rec.require_json()["exit_code"], 1)
        self.assertTrue(child.is_file())

        miss_del = self.node_client.post_action(
            "files.delete",
            {"path": str(case_dir / "missing_item.txt")},
        )
        self.assertEqual(miss_del.status, 200, miss_del.text)
        self.assertFalse(miss_del.require_json()["ok"])

        yes_rec = self.node_client.post_action(
            "files.delete",
            {"path": str(target_dir), "recursive": True},
        )
        self.assertEqual(yes_rec.status, 200, yes_rec.text)
        yes_json = yes_rec.require_json()
        self.assertTrue(yes_json["ok"])
        self.assertGreaterEqual(yes_json["data"]["removed_count"], 2)
        self.assertFalse(target_dir.exists())

    def test_f2_files_delete_root_refused_stat_missing_and_linux_fs_contract(self) -> None:
        case_dir = self._case_dir()

        root_del = self.node_client.post_action(
            "files.delete",
            {"path": "C:\\", "recursive": True},
        )
        self.assertEqual(root_del.status, 200, root_del.text)
        root_json = root_del.require_json()
        self.assertFalse(root_json["ok"])
        self.assertEqual(root_json["exit_code"], 1)
        self.assertIn("root", root_json["error"].lower())

        stat_miss = self.node_client.post_action(
            "files.stat",
            {"path": str(case_dir / "no_such_entry")},
        )
        self.assertEqual(stat_miss.status, 200, stat_miss.text)
        stat_json = stat_miss.require_json()
        self.assertFalse(stat_json["ok"])
        self.assertEqual(stat_json["exit_code"], 1)
        self.assertFalse(stat_json["data"]["exists"])

        # files.mkdir on existing directory is idempotent (created=False); on existing file fails
        f_existing = case_dir / "regular.txt"
        f_existing.write_text("x", encoding="utf-8")
        mkdir_existing = self.node_client.post_action("files.mkdir", {"path": str(case_dir)})
        self.assertEqual(mkdir_existing.status, 200, mkdir_existing.text)
        self.assertTrue(mkdir_existing.require_json()["ok"])
        self.assertFalse(mkdir_existing.require_json()["data"]["created"])

        mkdir_file = self.node_client.post_action("files.mkdir", {"path": str(f_existing)})
        self.assertEqual(mkdir_file.status, 200, mkdir_file.text)
        self.assertFalse(mkdir_file.require_json()["ok"])

        linux_contracts = inspect_linux_contracts()
        self.assertTrue(linux_contracts["has_std_filesystem"])


if __name__ == "__main__":
    unittest.main()
