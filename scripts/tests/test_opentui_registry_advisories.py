import importlib.util
from pathlib import Path
import tomllib
import unittest


SPEC = importlib.util.spec_from_file_location(
    "registry_view", Path(__file__).resolve().parents[1] / "check-opentui-registry-advisories.py"
)
VIEW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VIEW)


def synthetic_lock(*versions, build_edge):
    packages = "".join(
        f'[[package]]\nname = "sha2"\nversion = "{version}"\n'
        f'source = "{VIEW.REGISTRY}"\nchecksum = "{VIEW.SHA2_CHECKSUMS[version]}"\n\n'
        for version in versions
    )
    return packages + (
        '[[package]]\nname = "rejentt-opentui-shell"\nversion = "0.0.0"\n'
        'dependencies = [\n "rejentt-opentui-no-video",\n]\n\n'
        '[[package]]\nname = "rejentt-opentui-no-video"\nversion = "0.9.19"\n'
        'dependencies = [\n "rejentt-opentui-sys-no-video",\n]\n\n'
        '[[package]]\nname = "rejentt-opentui-sys-no-video"\nversion = "0.9.19"\n'
        f'dependencies = [\n "{build_edge}",\n]\n'
    )


class RegistryViewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_manifest = VIEW.MANIFEST.read_text(encoding="utf-8")

    def check_projection(self, original_lock):
        manifest, lock = VIEW.restore_registry_view(self.original_manifest, original_lock)
        original = tomllib.loads(original_lock)["package"]
        projected = {package["name"]: package for package in tomllib.loads(lock)["package"]
                     if package["name"] in VIEW.CHECKSUMS}
        for name, checksum in VIEW.CHECKSUMS.items():
            self.assertEqual(projected[name]["version"], VIEW.VERSION)
            self.assertEqual(projected[name]["source"], VIEW.REGISTRY)
            self.assertEqual(projected[name]["checksum"], checksum)
        self.assertNotIn("dependencies", projected["opentui-sys"])
        self.assertIn('opentui = "=0.9.19"', manifest)
        def unchanged(packages):
            return [package for package in packages if package["name"] not in [
                "rejentt-opentui-no-video", "rejentt-opentui-sys-no-video",
                "rejentt-opentui-shell", "opentui", "opentui-sys",
            ]]
        self.assertEqual(unchanged(original), unchanged(tomllib.loads(lock)["package"]))
        return manifest, lock

    def test_single_reviewed_sha2_identity(self):
        self.check_projection(synthetic_lock("0.11.3", build_edge="sha2"))

    def test_disambiguated_reviewed_sha2_build_identity(self):
        self.check_projection(synthetic_lock("0.10.9", "0.11.3", build_edge="sha2 0.11.3"))

    def test_reject_wrong_or_ambiguous_build_edge_and_unknown_registry_inputs(self):
        for edge in ("sha2", "sha2 0.10.9", "sha2 0.11.3", "unexpected"):
            lock = synthetic_lock("0.10.9", "0.11.3", build_edge=edge)
            if edge == "sha2 0.11.3":
                lock = lock.replace(VIEW.SHA2_CHECKSUMS["0.10.9"], "0" * 64)
            with self.subTest(edge=edge), self.assertRaises(ValueError):
                VIEW.restore_registry_view(self.original_manifest, lock)
        lock = synthetic_lock("0.11.3", build_edge="sha2").replace('version = "0.11.3"', 'version = "0.11.4"')
        with self.assertRaises(ValueError):
            VIEW.restore_registry_view(self.original_manifest, lock)

    def test_actual_companion_projection_preserves_all_other_locked_packages(self):
        self.check_projection(VIEW.MANIFEST.with_name("Cargo.lock").read_text(encoding="utf-8"))
