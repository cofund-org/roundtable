"""Read section boundaries without changing instructions, names or index spaces."""


def read_u32(data, offset):
    value = 0
    for shift in range(0, 35, 7):
        if offset >= len(data):
            raise ValueError("truncated WebAssembly integer")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80 and value <= 0xffffffff:
            return value, offset
    raise ValueError("invalid WebAssembly integer")


def sections(data):
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("expected a WebAssembly module")
    offset = 8
    while offset < len(data):
        start = offset
        size, body = read_u32(data, start + 1)
        offset = body + size
        if offset > len(data):
            raise ValueError("truncated WebAssembly section")
        yield data[start], start, body, offset
