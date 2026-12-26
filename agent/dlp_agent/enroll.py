"""CLI shortcut allowing `python -m dlp_agent.enroll --server ... --token ...`."""

import sys
from dlp_agent.enrollment import main

if __name__ == "__main__":
    sys.exit(main())
