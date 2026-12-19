#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""The Python model of the oracle, with the same stdin/stdout protocol and exit statuses.

It is a reference for the golden vectors and for testing `run_vectors.sh` before Rattle is built:

    tools/run_vectors.sh tools/model_oracle.py vectors

It is *not* verified; the Rattle oracle is the one that Nuthatch should run.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from abi_vectors import oracle  # noqa: E402

line, status = oracle(sys.stdin.buffer.read())
sys.stdout.write(line + "\n")
sys.exit(status)
