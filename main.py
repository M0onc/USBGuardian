import json
import sys

from core.service import scan_report, self_test, watch


def _interval(argv):
    if "--interval" in argv:
        index = argv.index("--interval")
        if index + 1 >= len(argv):
            return 2
        try:
            return min(60, max(1, int(argv[index + 1])))
        except ValueError:
            return 2
    return 2


def main(argv):
    if "--self-test" in argv:
        failed = self_test()
        if failed:
            print("self-test failed", file=sys.stderr)
        else:
            print("self-test ok")
        return failed
    if "--watch" in argv:
        return watch(_interval(argv))
    json.dump(scan_report(), sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
