"""Hygiene: no unrelated project code or terms, no BOM bytes, no private internals, public keys only."""
import ast
import os
from pathlib import Path

from helpers import ROOT

# Terms are assembled from pieces so this file does not itself contain them.
FORBIDDEN = [
    bytes.fromhex("61757261").decode(),
    bytes.fromhex("6175726f").decode(),
    bytes.fromhex("636f696e").decode(),
    bytes.fromhex("67726164696e67").decode(),
    bytes.fromhex("677261646572").decode(),
    bytes.fromhex("6d61726b6574706c616365").decode(),
    bytes.fromhex("74726164696e67").decode(),
    bytes.fromhex("63616c6962726174696f6e").decode(),
    bytes.fromhex("6d6574616c").decode(),
    bytes.fromhex("746565646576696365").decode(),
    bytes.fromhex("73736d").decode(),
    bytes.fromhex("746b696e746572").decode(),
    bytes.fromhex("6c6f76696e67").decode(),
    bytes.fromhex("76697375616c5f66696e6765727072696e74").decode(),
    bytes.fromhex("70686f746f").decode(),
    bytes.fromhex("706174656e742070656e64696e67").decode(),
    bytes.fromhex("616769").decode(),
    bytes.fromhex("736570742035").decode(),
    bytes.fromhex("73657074656d6265722035").decode(),
    bytes.fromhex("323032362d30392d3035").decode(),
    bytes.fromhex("70636773").decode(),
    bytes.fromhex("6e6763").decode(),
    bytes.fromhex("777374636f696e").decode(),
    bytes.fromhex("626c61636b5f626f78").decode(),
    bytes.fromhex("7468726573686f6c645f776569676874").decode(),
]
TEXT_SUFFIXES = {".py", ".md", ".toml", ".json", ".txt", ""}
ALLOWED_IMPORTS = {
    "__future__", "hashlib", "json", "os", "threading", "uuid", "math", "time", "argparse", "sys",
    "pathlib", "typing", "types", "fcntl", "cryptography",
}


ALLOWED_IMAGES = {
    "docs/sri-integrity-diagram.png": (b"\x89PNG\r\n\x1a\n",),
    "docs/sri-integrity-demo.gif": (b"GIF87a", b"GIF89a"),
}

def _is_allowed_image(p):
    rel = p.relative_to(ROOT).as_posix()
    if rel not in ALLOWED_IMAGES:
        return False
    assert not p.is_symlink(), p
    assert p.read_bytes().startswith(ALLOWED_IMAGES[rel]), p
    return True


def _files():
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".pytest_cache", ".git")]
        for f in filenames:
            out.append(Path(dirpath) / f)
    return out


def test_no_bom_bytes_anywhere():
    for p in _files():
        assert not p.read_bytes().startswith(b"\xef\xbb\xbf"), p


def test_all_files_are_utf8():
    for p in _files():
        if _is_allowed_image(p):
            continue
        p.read_bytes().decode("utf-8")


def test_no_forbidden_terms():
    import re
    for p in _files():
        if p.name == "SHA256SUMS":
            continue
        if _is_allowed_image(p):
            continue
        text = p.read_text(encoding="utf-8").lower()
        for term in FORBIDDEN:
            if term in (bytes.fromhex("616769").decode(), bytes.fromhex("73736d").decode()):
                assert not re.search(r"\b" + term + r"\b", text), (p, term)
            else:
                assert term not in text, (p, term)


def test_only_standard_and_cryptography_imports():
    for p in (ROOT / "sri_integrity").glob("*.py"):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    assert a.name.split(".")[0] in ALLOWED_IMPORTS, (p, a.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    continue
                assert (node.module or "").split(".")[0] in ALLOWED_IMPORTS, (p, node.module)


def test_no_network_modules_used():
    for p in (ROOT / "sri_integrity").glob("*.py"):
        text = p.read_text(encoding="utf-8")
        for mod in ("socket", "urllib", "http.client", "requests"):
            assert f"import {mod}" not in text, (p, mod)


def test_no_private_keys_in_examples():
    for p in (ROOT / "examples").rglob("*"):
        if p.is_file():
            assert "private" not in p.read_text(encoding="utf-8").lower(), p


def test_no_cache_or_build_artifacts():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        for d in dirnames:
            assert d not in ("__pycache__", ".pytest_cache", "build", "dist"), d
