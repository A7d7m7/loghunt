import argparse
import json
from .storage import import_file
from .web import create_app


def main():
    parser = argparse.ArgumentParser(prog='loghunt')
    parser.add_argument('--db', default='instance/loghunt.db')
    commands = parser.add_subparsers(dest='command', required=True)
    ingest = commands.add_parser('import', help='Import a supported SSH log file')
    ingest.add_argument('file')
    ingest.add_argument('--year', type=int, help='Year for legacy syslog; timestamps assumed UTC')
    serve = commands.add_parser('serve', help='Start the local dashboard')
    serve.add_argument('--port', type=int, default=5000)
    serve.add_argument('--threshold', type=int, default=5)
    serve.add_argument('--window', type=int, default=300, help='Window in seconds')
    args = parser.parse_args()
    try:
        if args.command == 'import':
            print(json.dumps(import_file(args.file, args.db, year=args.year)))
        else:
            create_app(args.db, threshold=args.threshold, window_seconds=args.window).run(
                host='127.0.0.1', port=args.port, debug=False)
    except (OSError, ValueError) as error:
        parser.exit(1, f'loghunt: {error}\n')


if __name__ == '__main__':
    main()
