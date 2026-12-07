"""Count production Rust source across a crate's module tree.

Run with Python 3.11+, tree-sitter 0.27.0, and tree-sitter-rust 0.24.2.
This audit tool is independent of the application's Cargo and Gradle builds.
"""

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path

import tree_sitter_rust
from tree_sitter import Language, Node, Parser


def arguments(body: str) -> list[str]:
    """Split a cfg expression's arguments at the outermost commas."""
    parts = []
    start = depth = 0
    for i, char in enumerate(body):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(body[start:i])
            start = i + 1
    if body[start:]:
        parts.append(body[start:])
    return parts


def production_cfg(expr: str) -> bool | None:
    """None means the expression could hold in some production configuration."""
    if expr in {"test", 'feature="test-support"'}:
        return False
    op, separator, rest = expr.partition("(")
    if not separator or op not in {"all", "any", "not"}:
        return None
    values = [production_cfg(arg) for arg in arguments(rest[:-1])]
    if op == "not":
        return None if values[0] is None else not values[0]
    decisive = op == "any"
    if decisive in values:
        return decisive
    if None in values:
        return None
    return not decisive


def test_attribute(attribute: str) -> bool:
    text = re.sub(r'\s+', '', attribute)
    if text in {"#[test]", "#[wasm_bindgen_test]"}:
        return True
    return text.startswith("#[cfg(") and production_cfg(text[6:-2]) is False


@dataclass
class FileInfo:
    lines: int
    dependencies: list[tuple[Path, bool]]


def module_paths(name: str, attributes: list[str], parent: Path, nested: Path):
    """Yield source paths and whether a path is reserved for tests."""
    default_in_production = True
    for text in attributes:
        text = re.sub(r"\s+", "", text)
        if text.startswith("#[cfg_attr("):
            condition, *attrs = arguments(text[11:-2])
            applies = production_cfg(condition)
        else:
            attrs = [text[2:-1]]
            applies = True
        for attr in attrs:
            path = re.fullmatch(r'path="([^"]+)"', attr)
            if path:
                yield parent / path[1], applies is False
                if applies is True:
                    default_in_production = False
    for path in (nested / (name + ".rs"), nested / name / "mod.rs"):
        if path.is_file():
            yield path, not default_in_production


def inspect(path: Path, parser: Parser) -> FileInfo:
    source = path.read_bytes()
    source_lines = source.splitlines()
    lines = set()
    dependencies = []
    file_dir = path.parent
    module_dir = file_dir if path.stem in {"lib", "main", "mod"} else path.with_suffix("")

    def visit(node: Node, test: bool, nested: Path) -> None:
        if "comment" in node.type or node.type == "shebang":
            return
        if not node.child_count:
            if not test:
                for i in range(node.start_point.row, min(node.end_point.row + 1, len(source_lines))):
                    if source_lines[i].strip():
                        lines.add(i)
            return
        attributes = []
        for child in node.children:
            if child.type == "attribute_item":
                attributes.append(child)
                continue
            if "comment" in child.type:
                continue
            texts = [a.text.decode() for a in attributes]
            child_test = test or any(test_attribute(text) for text in texts)
            for attribute in attributes:
                visit(attribute, child_test, nested)
            attributes.clear()
            child_dir = nested
            if child.type == "mod_item":
                name = child.child_by_field_name("name").text.decode()
                if child.child_by_field_name("body") is None:
                    parent = file_dir if nested == module_dir else nested
                    for target, path_test in module_paths(name, texts, parent, nested):
                        if target.is_file():
                            dependencies.append((target.resolve(), child_test or path_test))
                else:
                    child_dir = nested / name
            elif child.type == "macro_invocation":
                include = re.fullmatch(r'include!\s*\(\s*"([^"]+)"\s*\)', child.text.decode())
                if include:
                    dependencies.append(((file_dir / include[1]).resolve(), child_test))
            visit(child, child_test, child_dir)

    visit(parser.parse(source).root_node, False, module_dir)
    return FileInfo(len(lines), dependencies)


def reachable(start: Path, files: dict[Path, FileInfo], include_tests: bool) -> set[Path]:
    found = set()
    stack = [start]
    while stack:
        path = stack.pop()
        if path in found or path not in files:
            continue
        found.add(path)
        stack.extend(child for child, test in files[path].dependencies if include_tests or not test)
    return found


def measure(crate: Path, parser: Parser) -> dict:
    src = crate.resolve() / "src"
    files = {path: inspect(path, parser) for path in sorted(src.rglob("*.rs"))}
    start = src / "lib.rs"
    if start not in files:
        raise ValueError(f"Missing library entry point: {start}")
    live = reachable(start, files, include_tests=False)
    linked = reachable(start, files, include_tests=True)
    return {
        "production_lines": sum(files[path].lines for path in live),
        "production_files": len(live),
        "per_file": {str(path.relative_to(src)): files[path].lines for path in sorted(live)},
        "unresolved_files": [str(path.relative_to(src)) for path in sorted(files.keys() - linked)],
    }


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("crates", type=Path, nargs="+")
    args.add_argument("--json", action="store_true")
    opts = args.parse_args()
    parser = Parser(Language(tree_sitter_rust.language()))
    results = {str(crate): measure(crate, parser) for crate in opts.crates}
    if opts.json:
        print(json.dumps(results, indent=2))
    else:
        for crate, result in results.items():
            print(f"{crate}: {result['production_lines']:,} production lines in {result['production_files']} files")
            for name in result["unresolved_files"]:
                print(f"  Inspect unlinked source: {name}")


if __name__ == "__main__":
    main()
