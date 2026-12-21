# -*- mode: python ; coding: utf-8 -*-

from importlib.util import find_spec
from pathlib import Path
from runpy import run_path

scripts = Path(SPECPATH) / "scripts"
for dependency in ("dns", "idna", "ipwhois", "tqdm"):
    if find_spec(dependency) is None:
        raise SystemExit(f"Missing {dependency}. Install scripts/requirements-build.txt.")

# Generate an importable module only in PyInstaller's build directory.
compile_assignments = run_path(str(scripts / "show_package_ip.py"))["compile_assignments"]
try:
    tables = compile_assignments(scripts / "iana_address_assignments.csv")
except (OSError, RuntimeError) as exc:
    raise SystemExit(f"Cannot compile IANA assignments: {exc}") from exc
generated = Path(workpath) / "_show_package_iana.py"
generated.write_text(f"TABLES = {tables!r}\n", encoding="utf-8")

a = Analysis(
    [str(scripts / "export_objects.py")],
    pathex=[workpath],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # tqdm's optional plotting, notebook and dataframe integrations are unused.
    excludes=['matplotlib', 'numpy', 'pandas', 'scipy', 'IPython', 'ipywidgets'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='export_objects',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
