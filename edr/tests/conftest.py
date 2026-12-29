# The older suites call the console at the root ("/api/...", redirects to "/"), as with EDR_BASE_PATH="" (no prefix).
# The /edr prefix (the Security Center gateway default) is tested in test_security_center_prefix.py, which sets it per test.
import os

os.environ["EDR_BASE_PATH"] = ""
