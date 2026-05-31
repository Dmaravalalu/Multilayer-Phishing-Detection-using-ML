"""CNS (Cryptography & Network Security) analyzer layers.

Phases 6-11 from prompts2.md. Each module exposes an `analyze(...)` method
that returns a structured dict with a `score` in [0, 100] consumed by the
hybrid decision engine.
"""
