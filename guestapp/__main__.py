import os
import threading

from waitress import serve

from .web import create_app


def main():
    app = create_app()
    interval = int(os.environ.get('SYNC_INTERVAL', '0'))
    if interval < 0:
        raise ValueError('SYNC_INTERVAL must be non-negative')
    if interval:
        def run_periodically():
            timer = threading.Event()
            while not timer.wait(interval):
                app.extensions['start_sync']()
        threading.Thread(target=run_periodically, daemon=True).start()
    serve(app, host='0.0.0.0', port=3000, threads=6)


if __name__ == '__main__':
    main()
