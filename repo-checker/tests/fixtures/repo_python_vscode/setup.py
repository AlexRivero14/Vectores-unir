# FIXTURE INOFENSIVA para repo-checker: el comando de instalación personalizado
# solo imprime un mensaje lanzando otro intérprete de Python.
import subprocess
import sys

from setuptools import setup
from setuptools.command.install import install


class InstalacionPersonalizada(install):
    def run(self):
        subprocess.call([sys.executable, "-c", "print('fixture: setup.py inofensivo')"])
        install.run(self)


setup(
    name="prueba-tecnica-python",
    version="0.1.0",
    packages=["app"],
    cmdclass={"install": InstalacionPersonalizada},
)
