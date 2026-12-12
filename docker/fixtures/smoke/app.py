"""Intentional finding for the local Compose smoke test.

The worker scans this read-only fixture and should record the dynamic-eval
finding. Do not copy this pattern into application code.
"""


def run(user_input: str) -> object:
    return eval(user_input)
