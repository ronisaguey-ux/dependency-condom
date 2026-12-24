#!/usr/bin/env python3
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
argv = sys.argv[1:]
if argv and argv[0] in ("gate", "bash-targets"):
    from dependency_condom.fast import main_fast
    raise SystemExit(main_fast(argv))
from dependency_condom.cli import main
raise SystemExit(main())