"""Run the whole shift once, in a temporary out/ folder, and share it with every test."""
import os
import tempfile
from types import SimpleNamespace

import pytest

os.environ["SOC_OUT"] = tempfile.mkdtemp(prefix="soc-test-")      # before soc.common reads it


def opts(**kw):
    base = dict(pause=False, verbose=False, no_llm=True, threshold=None, broad=False, approve=False)
    return SimpleNamespace(**{**base, **kw})


@pytest.fixture(scope="session")
def shift():
    from soc import close, correlate, detect, enrich, respond, score, summarize, ueba
    for stage in (detect, ueba, correlate, enrich, score, summarize, respond, close):
        stage.run(opts())
    from soc.common import OUT
    return OUT
