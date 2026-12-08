import threading

from waitress import serve

from .web import create_app


def main():
    app = create_app()
    threading.Thread(target=app.extensions['operations'].schedule, daemon=True).start()
    serve(app, host='0.0.0.0', port=3000, threads=6)


if __name__ == '__main__':
    main()
