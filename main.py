import json
import sys

from core.service import scan_report, self_test


def main(argv):
    if "--self-test" in argv:
        failed = self_test()
        if failed:
            print("self-test failed", file=sys.stderr)
        else:
            print("self-test ok")
        return failed
    json.dump(scan_report(), sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
