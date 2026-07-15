import os

# Shim package: make top-level `src` resolve to `server-api/src` when running
# from the workspace root so existing start commands like
# `uvicorn src.app:app` continue to work.
_shim_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "server-api", "src"))
if os.path.isdir(_shim_path):
    # Prepend to package search path for this package
    __path__.insert(0, _shim_path)

__all__ = []
