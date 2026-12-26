"""Shared pymobiledevice3 (pmd) resolution for the pwn/server/native-call tools.

One resolver, one precedence order, one install hint:

  1. an explicit executable: ``--pmd`` or ``W18_PMD`` (must be an executable;
     an invalid explicit value fails loudly instead of being silently reset),
  2. ``pymobiledevice3`` on PATH (``shutil.which``),
  3. the same Python that is running this process as a module:
     ``[sys.executable, "-B", "-m", "pymobiledevice3"]``.

The pinned version is the one in ``requirements.txt``.  The module is needed by
the in-process WebDriver/WebInspector probes and the CLI by the subprocess
calls; installing the pinned package into the Python that runs ``./pwn``
provides both.
"""
import os
import re
import shutil
import subprocess
import sys

PMD_VERSION = "11.75.0"
INSTALL_HINT = (
    "install pymobiledevice3==%s into the same Python that runs ./pwn "
    "(python -m pip install -r requirements.txt), or set "
    "W18_PMD=/path/to/pymobiledevice3" % PMD_VERSION
)
_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+)")


class PmdError(RuntimeError):
    """An explicit pmd path is unusable (or resolution failed)."""


def _executable(path):
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def resolve(explicit=None, env=None, python=None):
    """Return ``(argv, source)`` for invoking pymobiledevice3.

    ``explicit`` is the ``--pmd`` argument (None when absent); otherwise
    ``W18_PMD`` is consulted.  An explicit value that is not an executable
    raises :class:`PmdError` with the install hint.
    """
    e = os.environ if env is None else env
    raw = explicit
    if raw is None or str(raw).strip() == "":
        raw = e.get("W18_PMD")
    raw = str(raw or "").strip()
    if raw:
        path = raw
        if os.sep not in raw and (os.altsep is None or os.altsep not in raw):
            found = shutil.which(raw)
            if found:
                path = found
        if not _executable(path):
            raise PmdError(
                "pymobiledevice3 executable %r is not an executable file; %s"
                % (raw, INSTALL_HINT))
        return [path], "explicit"
    which = shutil.which("pymobiledevice3")
    if which and _executable(which):
        return [which], "path"
    return [python or sys.executable, "-B", "-m", "pymobiledevice3"], "module"


def argv(explicit=None, env=None, python=None):
    """Convenience wrapper returning only the argv list."""
    return resolve(explicit=explicit, env=env, python=python)[0]


def check_cli(argv_list, timeout=10.0):
    """Run ``<pmd> version`` -> (ok, version_or_empty, detail)."""
    try:
        p = subprocess.run(list(argv_list) + ["version"], capture_output=True,
                           text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, check=False)
    except FileNotFoundError:
        return False, "", "executable not found"
    except subprocess.TimeoutExpired:
        return False, "", "`version` timed out after %ss" % timeout
    except OSError as exc:
        return False, "", str(exc)
    out = (p.stdout or "") + (p.stderr or "")
    if p.returncode != 0:
        return False, "", ("`version` rc=%s: %s"
                           % (p.returncode, out.strip()[:160]))
    m = _VERSION_RE.search(out)
    if not m:
        return False, "", "`version` returned no dotted version: %r" % (
            out.strip()[:120],)
    return True, m.group(1), out.strip()[:160]


def check_module(python=None, timeout=10.0, env=None):
    """Import pymobiledevice3 in ``python`` -> (ok, version_or_empty, detail)."""
    code = (
        "import importlib.metadata as m\n"
        "import pymobiledevice3\n"
        "try:\n"
        "    v = m.version('pymobiledevice3')\n"
        "except Exception:\n"
        "    v = getattr(pymobiledevice3, '__version__', '')\n"
        "print(v)\n"
    )
    try:
        p = subprocess.run([python or sys.executable, "-B", "-c", code],
                           capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, check=False, env=env)
    except subprocess.TimeoutExpired:
        return False, "", "module import timed out after %ss" % timeout
    except OSError as exc:
        return False, "", str(exc)
    out = (p.stdout or "").strip()
    err = (p.stderr or "").strip()
    if p.returncode != 0:
        return False, "", (err or out or "import failed")[:200]
    m = _VERSION_RE.search(out)
    if not m:
        return False, "", "module returned no version: %r" % (out[:120],)
    return True, m.group(1), out[:160]
