"""A child agent: its task is its last argument; it prints an answer and exits."""

import sys

print(f"done: {sys.argv[-1]}")
