# Contributing

The most valuable contribution is **evidence**, not code:

1. Run `aidi probe serve` against a manifest you host and point real agents at it.
2. Open an issue titled `Probe result: <agent>` with the output of `aidi probe report`, including the negative results.

Code contributions: `pip install -e ".[dev]"` then `pytest`. Changes to the schema or the signing format need a spec update in the same pull request and a test that fails without the change. Please keep client or personal names out of examples; use the fictional Sample PC Shop.
