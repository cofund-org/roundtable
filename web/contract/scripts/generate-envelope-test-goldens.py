#!/usr/bin/env python3
"""Embed authoritative Rust envelope vectors without maintaining a second fixture copy."""
from pathlib import Path
import json
import sys

source, destination = map(Path, sys.argv[1:])
destination.parent.mkdir(parents=True, exist_ok=True)
lines = ["package org.roundtable", "", "internal object EnvelopeGoldenData {",
         "    fun read(name: String): String = when (name) {"]
for name in ("envelopes-v1", "projections-v1", "commands-v1", "app-reads-v2", "app-archives-v3", "app-network-v4", "app-failures-v5", "app-proposals-v6", "app-local-state-v7", "app-public-read-v8", "app-opening-v9", "app-private-read-v11", "app-invitation-v13", "app-session-lifecycle-v17", "app-factory-setup-v18", "app-diagnostics-v19", "diagnostic-page-transfer-v1"):
    value = (source / (name + ".json")).read_text(encoding="utf-8")
    chunks = [json.dumps(value[i:i + 6000]).replace("$", "\\$") for i in range(0, len(value), 6000)]
    lines.append("        " + json.dumps(name) + " -> listOf(" + ",\n".join(chunks) + ').joinToString("")')
lines += ['        else -> error("Unknown envelope vector")', "    }", "}"]
destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
