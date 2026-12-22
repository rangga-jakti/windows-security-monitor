import os
import sys
import tempfile

# Make the flat modules at the repo root importable, and run from a
# scratch directory so importing alerts (which opens the log file)
# and the exporters never write into the repo during tests.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(tempfile.mkdtemp(prefix="wsm-tests-"))
