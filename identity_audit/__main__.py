import argparse
import json
import sys
from pathlib import Path

from .audit import analyze, load_feeds, markdown


def main(argv=None):
    parser = argparse.ArgumentParser(description='Audit temporary access from local JSONL feeds.')
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('analyze', help='correlate approval, access and revocation logs')
    command.add_argument('--input', required=True, type=Path, help='directory containing version 1 feeds')
    command.add_argument('--report', type=Path, help='write a new Markdown report')
    command.add_argument('--json-out', type=Path, help='write a new JSON report')
    command.add_argument('--fail-on-violations', action='store_true', help='exit 1 for a confirmed rule violation')
    args = parser.parse_args(argv)

    try:
        report = analyze(*load_feeds(args.input))
        rendered = markdown(report)
        if args.report:
            with args.report.open('x', encoding='utf-8') as output:
                output.write(rendered)
        if args.json_out:
            with args.json_out.open('x', encoding='utf-8') as output:
                json.dump(report, output, indent=2, ensure_ascii=False)
                output.write('\n')
    except (OSError, ValueError) as error:
        print(f'identity-audit: {error}', file=sys.stderr)
        return 2

    if not args.report:
        print(rendered, end='')
    return int(args.fail_on_violations and report['counts']['violations'] > 0)


if __name__ == '__main__':
    raise SystemExit(main())
