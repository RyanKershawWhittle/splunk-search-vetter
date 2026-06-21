#!/usr/bin/env python
"""Splunk modular-input entry-point shim.

Splunk's ModularInputs framework requires the script filename to match the
input scheme name (`[search_vetter://...]` in inputs.conf). All the actual
logic lives in `vet_searches.py` — this file just dispatches into it.
"""
import os
import sys

APP_BIN = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_BIN)
sys.path.insert(0, os.path.join(APP_BIN, "lib"))

from vet_searches import SearchVetterInput  # noqa: E402


if __name__ == "__main__":
    sys.exit(SearchVetterInput().run(sys.argv))
