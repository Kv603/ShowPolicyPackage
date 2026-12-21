# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

import tldextract

scripts = Path(SPECPATH) / "scripts"
# tldextract loads this hidden resource via pkgutil.get_data inside its package.
snapshot = Path(tldextract.__file__).with_name(".tld_set_snapshot")

a = Analysis(
    [str(scripts / "validate_domains.py")],
    datas=[
        (str(scripts / "iana_tlds.txt"), "."),
        (str(snapshot), "tldextract"),
    ],
    # The console progress bar needs no plotting, dataframe or notebook integrations.
    excludes=["matplotlib", "numpy", "pandas", "scipy", "IPython", "ipywidgets"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="validate_domains",
    console=True,
)
