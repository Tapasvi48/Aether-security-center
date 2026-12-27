import os

# The TCP scan method (scanner.tcp_scan_method) must not depend on the machine that runs the tests: under Docker
# Desktop the detection would turn every expected -sS / masscan command into a connect scan.
os.environ.setdefault("EASM_DOCKER_DESKTOP", "0")
