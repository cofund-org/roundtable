#!/usr/bin/env python3
"""Embed the existing authoritative vectors in the common test executable, including Native."""
from pathlib import Path
import json
import sys
source, destination = map(Path, sys.argv[1:])
destination.parent.mkdir(parents=True, exist_ok=True)
lines = ['package org.roundtable.ui.mark', '', 'internal object MarkGoldenData {', '    fun read(name: String): String = when (name) {']
for file in sorted(source.glob('*.json')):
    value = file.read_text()
    chunks = [json.dumps(value[i:i+8000]).replace('$', '\\$') for i in range(0, len(value), 8000)]
    lines.append('        '+json.dumps(file.stem)+' -> listOf('+',\n'.join(chunks)+').joinToString("")')
lines += ['        else -> error("Unknown mark vector: $name")', '    }', '}']
destination.write_text('\n'.join(lines)+'\n')
