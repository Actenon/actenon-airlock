"""Print the licence texts that must accompany a released airlockd binary.

Usage: python3 release/third_party_licenses.py TARGET   (from the daemon directory)
"""

import json
import pathlib
import subprocess
import sys

NAMES = ("license", "licence", "copying", "notice", "copyright", "unlicense")


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def shipped(metadata):
    """Packages linked into the binary: no build-time or test-only ones."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    todo, seen = [metadata["resolve"]["root"]], set()
    while todo:
        package = todo.pop()
        if package in seen:
            continue
        seen.add(package)
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                todo.append(dependency["pkg"])
    return seen - {metadata["resolve"]["root"]}


def main():
    metadata = json.loads(
        run("cargo", "metadata", "--locked", "--format-version", "1",
            "--filter-platform", sys.argv[1])
    )
    wanted = shipped(metadata)
    packages = [p for p in metadata["packages"] if p["id"] in wanted]
    print("airlockd includes the following third-party software.")
    for package in sorted(packages, key=lambda p: (p["name"], p["version"])):
        root = pathlib.Path(package["manifest_path"]).parent
        texts = [p for p in sorted(root.iterdir())
                 if p.is_file() and p.name.lower().startswith(NAMES)]
        print(f"\n{'=' * 78}\n{package['name']} {package['version']}")
        print(f"Licence: {package['license']}\nSource: {package['repository']}")
        if not texts:
            print(f"Authors: {', '.join(package['authors']) or 'see source'}")
        for path in texts:
            print(f"\n--- {path.name}\n{path.read_text(errors='replace').strip()}")
    # The Rust standard library, and the C library where it is linked in.
    docs = pathlib.Path(run("rustc", "--print", "sysroot").strip()) / "share/doc/rust"
    print(f"\n{'=' * 78}\nThe Rust standard library and the libraries it includes\n")
    print((docs / "COPYRIGHT-library.html").read_text())


if __name__ == "__main__":
    main()
