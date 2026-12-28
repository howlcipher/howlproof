"""Where a bundle may write, and which directories may be read back as a bundle.

The escape cases put a real bundle at the escape target. Without one, a lookup would
fail only because nothing is there, which says nothing about confinement.
"""

import json

import pytest

from howlproof.evidence import Bundle, BundleError, find_bundle

OLDER = "hp-20260101-000000-aaaaaaaaaaaa"
NEWER = "hp-20260202-000000-bbbbbbbbbbbb"
LATEST = "hp-20260303-000000-cccccccccccc"


def _fill(bundle):
    for name in ("target", "environment", "result", "handoff", "config"):
        bundle.write_json(f"{name}.json", {"name": name})
    bundle.write_jsonl("checks.jsonl", [{"check_id": "x"}])
    bundle.write_text("result.md", "# report")
    bundle.write_bytes("evidence/web/shot.png", b"\x89PNG\xff")


def _sealed(path):
    path.mkdir(parents=True)
    bundle = Bundle(path, path.name)
    _fill(bundle)
    bundle.seal({"artifact": "fixture"})
    return path.resolve()


@pytest.fixture
def root(tmp_path):
    path = tmp_path / "proof"
    path.mkdir()
    return path.resolve()


@pytest.fixture
def linked(tmp_path):
    """A bundle directory reached through a symlinked parent, as /home is on Fedora Atomic."""
    real = tmp_path / "real"
    (real / OLDER).mkdir(parents=True)
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    return tmp_path / "link" / OLDER, (real / OLDER).resolve()


# -- writing through a symlinked parent -------------------------------------


def test_a_bundle_path_is_resolved_on_construction(linked):
    through_link, real = linked
    assert Bundle(through_link, OLDER).path == real


@pytest.mark.parametrize(
    ("method", "value", "stored"),
    [
        ("write_json", {"a": 1}, b'{\n  "a": 1\n}\n'),
        ("write_text", "text", b"text"),
        ("write_bytes", b"\x00\xff", b"\x00\xff"),
        ("write_jsonl", [{"a": 1}, {"b": 2}], b'{"a": 1}\n{"b": 2}\n'),
    ],
)
def test_every_writer_works_through_a_symlinked_parent(linked, method, value, stored):
    through_link, real = linked
    getattr(Bundle(through_link, OLDER), method)("evidence/check/file", value)
    assert (real / "evidence" / "check" / "file").read_bytes() == stored


def test_a_bundle_seals_and_loads_through_a_symlinked_parent(linked):
    through_link, real = linked
    bundle = Bundle(through_link, OLDER)
    _fill(bundle)
    manifest = bundle.seal({"artifact": "fixture"})
    assert set(manifest["file_hashes"]) == {
        "target.json",
        "environment.json",
        "result.json",
        "handoff.json",
        "config.json",
        "checks.jsonl",
        "result.md",
        "evidence/web/shot.png",
    }
    assert json.loads((real / "manifest.json").read_text()) == manifest
    for path in (through_link, real):
        loaded = Bundle.load(path)
        assert loaded["manifest"] == manifest
        assert loaded["path"] == str(real)


# -- escapes from a bundle --------------------------------------------------


@pytest.mark.parametrize("through_symlink", [False, True])
@pytest.mark.parametrize(
    "name",
    [
        "../escape",
        "evidence/../../escape",
        f"../{OLDER}-other/file",
        "outward/file",
        ".",
        "",
        "ABSOLUTE",
    ],
)
def test_names_that_leave_the_bundle_are_refused(linked, tmp_path, name, through_symlink):
    through_link, real = linked
    outside = tmp_path / "outside"
    outside.mkdir()
    (real.parent / f"{OLDER}-other").mkdir()
    (real / "outward").symlink_to(outside, target_is_directory=True)
    if name == "ABSOLUTE":
        name = str(outside / "file")
    bundle = Bundle(through_link if through_symlink else real, OLDER)
    before = sorted(tmp_path.rglob("*"))
    with pytest.raises(BundleError, match="escapes the bundle"):
        bundle._safe(name)
    with pytest.raises(BundleError, match="escapes the bundle"):
        bundle.write_text(name, "nope")
    assert sorted(tmp_path.rglob("*")) == before


def test_a_nested_name_stays_allowed(linked):
    through_link, real = linked
    assert Bundle(through_link, OLDER)._safe("evidence/a/../b") == real / "evidence" / "b"


# -- looking up a named run -------------------------------------------------


def test_a_named_run_is_found(root, tmp_path):
    older = _sealed(root / OLDER)
    _sealed(root / NEWER)
    (tmp_path / "link").symlink_to(root, target_is_directory=True)
    assert find_bundle(root, OLDER) == older
    assert find_bundle(tmp_path / "link", OLDER) == older


def test_a_named_run_is_not_replaced_by_a_root_that_is_a_bundle(root):
    (root / "manifest.json").write_text("{}")
    older = _sealed(root / OLDER)
    assert find_bundle(root, OLDER) == older
    for run_id in (NEWER, "", "."):
        with pytest.raises(BundleError):
            find_bundle(root, run_id)


@pytest.mark.parametrize("run_id", ["", " ", "\t\n", ".", "..", "../escape", "a/b", "a\\b", "/"])
def test_a_run_id_that_is_not_a_plain_name_is_refused(root, run_id):
    _sealed(root / OLDER)
    _sealed(root.parent / "escape")
    for name in (" ", "\t\n", "a/b", "a\\b"):
        _sealed(root / name)
    (root.parent / "manifest.json").write_text("{}")
    with pytest.raises(BundleError, match="invalid run id"):
        find_bundle(root, run_id)


def test_an_absolute_run_id_is_refused(root, tmp_path):
    outside = _sealed(tmp_path / "elsewhere" / OLDER)
    inside = _sealed(root / OLDER)
    for path in (outside, inside):
        with pytest.raises(BundleError, match="invalid run id"):
            find_bundle(root, str(path))


@pytest.mark.parametrize("run_id", [NEWER, "hp-\0", "h" * 5000, "hp-\ud800"])
def test_a_run_id_that_names_nothing_is_a_bundle_error(root, run_id):
    _sealed(root / OLDER)
    with pytest.raises(BundleError):
        find_bundle(root, run_id)


def test_a_named_directory_without_a_manifest_is_refused(root):
    (root / OLDER / "manifest.json").mkdir(parents=True)
    (root / NEWER).mkdir()
    for run_id in (OLDER, NEWER):
        with pytest.raises(BundleError, match="no bundle"):
            find_bundle(root, run_id)


@pytest.mark.parametrize("inside", [True, False])
def test_a_named_symlink_to_a_bundle_is_refused(root, tmp_path, inside):
    target = _sealed((root if inside else tmp_path / "elsewhere") / OLDER)
    (root / NEWER).symlink_to(target, target_is_directory=True)
    with pytest.raises(BundleError, match="no bundle"):
        find_bundle(root, NEWER)


def _with_symlinked_manifest(path):
    _sealed(path)
    moved = path.parent.parent / f"{path.name}.manifest"
    (path / "manifest.json").rename(moved)
    (path / "manifest.json").symlink_to(moved)


def test_a_named_run_with_a_symlinked_manifest_is_refused(root):
    _with_symlinked_manifest(root / OLDER)
    with pytest.raises(BundleError, match="no bundle"):
        find_bundle(root, OLDER)


# -- discovering the latest run ---------------------------------------------


def test_a_root_that_is_a_bundle_is_returned(root):
    bundle = _sealed(root / OLDER)
    _sealed(bundle / NEWER)
    assert find_bundle(bundle) == bundle


def test_a_root_with_a_symlinked_manifest_is_not_a_bundle(root, tmp_path):
    (tmp_path / "manifest").write_text("{}")
    (root / "manifest.json").symlink_to(tmp_path / "manifest")
    with pytest.raises(BundleError, match="no bundles under"):
        find_bundle(root)
    older = _sealed(root / OLDER)
    assert find_bundle(root) == older


def test_the_latest_run_is_never_a_symlink(root, tmp_path):
    outside = _sealed(tmp_path / "elsewhere" / LATEST)
    (root / LATEST).symlink_to(outside, target_is_directory=True)
    _with_symlinked_manifest(root / "hp-20260404-000000-dddddddddddd")
    with pytest.raises(BundleError, match="no bundles under"):
        find_bundle(root)
    older = _sealed(root / OLDER)
    (root / "hp-20260505-000000-eeeeeeeeeeee").symlink_to(older, target_is_directory=True)
    assert find_bundle(root) == older
    newer = _sealed(root / NEWER)
    assert find_bundle(root) == newer
