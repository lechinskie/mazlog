import sys
from pathlib import Path

import pytest

from mazlog import config

sys.path.insert(0, str(Path(__file__).parent))  # tests/scenarios.py


@pytest.fixture(autouse=True)
def no_config_of_the_working_directory(monkeypatch, tmp_path_factory):
    """A mazlog.config.json where the tests are started must not change their results. A test that wants
    a config file goes to a directory of its own (monkeypatch.chdir), which this does not affect."""
    here = Path.cwd()
    load = config.load

    def isolated(path=None, must_exist=True):
        if path is None and Path.cwd() == here:
            return config.defaults()
        return load(path, must_exist)

    monkeypatch.setattr(config, "load", isolated)
