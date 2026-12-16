"""Summary character checks. Stdlib only. No network.

    python3 -I -S run_summary_chars.py

Runs vectors/summary-chars/run_vectors.py.
"""
import os
import runpy
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "vectors", "summary-chars", "run_vectors.py")
runpy.run_path(TARGET, run_name="__main__")
