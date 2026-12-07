"""Remove optional names from a release copy, preserving all other section bytes."""
from pathlib import Path
import sys
from wasm_sections import read_u32, sections


def strip_names(path):
    data = path.read_bytes()
    kept = [data[:8]]
    for section, start, body, offset in sections(data):
        if section == 0:
            length, name = read_u32(data, body)
            if name + length > offset:
                raise ValueError(f"{path.name}: truncated custom section")
            if data[name:name + length] == b"name":
                continue
        kept.append(data[start:offset])
    if sum(map(len, kept)) != len(data):
        path.write_bytes(b"".join(kept))


if __name__ == "__main__":
    for filename in sys.argv[1:]:
        strip_names(Path(filename))
