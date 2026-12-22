"""Effective settings: defaults.py overlaid with the user's config.py.

Every module does ``import settings as config`` and reads attributes
from here, so a fresh clone runs on defaults alone and a local
config.py only needs the values the user wants to change.
"""

import importlib.util
import os
from types import SimpleNamespace

import defaults

_HERE = os.path.dirname(os.path.abspath(__file__))


def _public_values(module):
    return {
        name: getattr(module, name)
        for name in dir(module)
        if name.isupper()
    }


def load_settings(config_path=None):
    """Return the merged settings as a namespace.

    config_path defaults to config.py next to this file. A missing
    file is fine and simply means "use the defaults". A config.py
    that exists but fails to load raises, so typos are not silently
    ignored.
    """
    values = _public_values(defaults)
    if config_path is None:
        config_path = os.path.join(_HERE, "config.py")
    if os.path.exists(config_path):
        spec = importlib.util.spec_from_file_location("user_config", config_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        values.update(_public_values(module))
    return SimpleNamespace(**values)


_merged = load_settings()
for _name, _value in vars(_merged).items():
    globals()[_name] = _value
