from sentinel_web_audit.engine import analyze
from sentinel_web_audit.reporting import main

if __name__ == "__main__":
    raise SystemExit(main('Sentinel Web Audit', analyze))
