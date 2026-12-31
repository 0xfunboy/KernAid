"""Read-only Windows boot controller boundaries. No VM, disk or lab profile."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rc23_boot as boot


class BootControllerTests(unittest.TestCase):
    def graph(self):
        args = boot.boot_args([])
        self.assertIn("-nodefaults", args)
        self.assertEqual(args[args.index("-nic") + 1], "none")
        nodes = [json.loads(args[i + 1]) for i, value in enumerate(args) if value == "-blockdev"]
        self.assertEqual(len(nodes), 4)
        mapping = {node["node-name"]: node for node in nodes}
        self.assertEqual(mapping["parent-file"]["filename"], str(boot.PARENT))
        self.assertEqual(mapping["parent"]["file"], "parent-file")
        self.assertEqual(mapping["boot"]["backing"], "parent")
        self.assertEqual(mapping["boot"]["file"], "overlay-file")
        self.assertEqual(mapping["overlay-file"]["filename"], "boot.qcow2")
        return {"query-named-block-nodes": [
            {"node-name": n["node-name"], "drv": n["driver"], "ro": n["read-only"],
             "image": {"virtual-size": boot.SIZE}} for n in nodes
        ], "query-block": [{"inserted": {"node-name": "boot"}}]}

    def test_controller_only_offers_copy_to_the_guest(self):
        graph = self.graph()
        boot.validate_graph(Mock(command=graph.__getitem__))
        for extra in [False, True]:
            with self.subTest(extra=extra):
                graph = self.graph()
                graph["query-block"] = graph["query-block"] * int(extra) + [{"inserted": {"node-name": "parent"}}]
                with self.assertRaises(ValueError):
                    boot.validate_graph(Mock(command=graph.__getitem__))

    def test_block_access_and_geometry_must_agree_with_runtime(self):
        for i in range(4):
            graph = self.graph()
            node = graph["query-named-block-nodes"][i]
            node["ro"] = not node["ro"]
            with self.assertRaises(ValueError):
                boot.validate_graph(Mock(command=graph.__getitem__))
        graph = self.graph()
        for node in graph["query-named-block-nodes"]:
            node["image"]["virtual-size"] -= 512
        with self.assertRaises(ValueError):
            boot.validate_graph(Mock(command=graph.__getitem__))

    def test_malformed_image_identity_aborts_before_reading_the_parent(self):
        for invalid in ("0" * 64, "", "a" * 63, "1" * 65, "z" * 64):
            with patch.object(boot, "parent_reader") as parent:
                with self.assertRaises(ValueError):
                    boot.run(invalid, 1, 180)
                parent.assert_not_called()


if __name__ == "__main__":
    unittest.main()
