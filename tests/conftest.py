import copy
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def unsigned():
    return json.loads((ROOT / "examples" / "sample-shop.unsigned.json").read_text(encoding="utf-8"))


@pytest.fixture
def signed_example():
    return json.loads((ROOT / "examples" / "sample-shop.aidi.json").read_text(encoding="utf-8"))


@pytest.fixture
def clone():
    return copy.deepcopy
