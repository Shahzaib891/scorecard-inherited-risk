"""Allow ``python -m inherited_risk``."""

import sys

from .cli import main

sys.exit(main())
