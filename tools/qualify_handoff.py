#!/usr/bin/env python3
"""Read-only campaign preparer for a source checkout or installed qualification harness."""
from pathlib import Path
import sys

# Installed qualification copies this wrapper beside its tests without a src tree.
src = Path(__file__).resolve().parents[1] / "src"
package = src / "code_sensei"
if "code_sensei" not in sys.modules and package.is_dir():
    if not all((package / name).is_file() for name in ("__init__.py", "handoff_preparation.py")):
        raise ImportError("Incomplete Code Sensei checkout; run the preparer from its reviewed source or installed wheel.")
    sys.path.insert(0, str(src))

from code_sensei.handoff_preparation import (
    CampaignError, MAX_ARTIFACT, MAX_MANIFEST, MODES, main, prepare, validate_manifest,
)

if __name__ == "__main__":
    raise SystemExit(main())
