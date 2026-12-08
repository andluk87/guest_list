import threading

from waitress import serve

from .web import create_app


def main():
    app = create_app()
    operations = app.extensions['operations']
    threading.Thread(target=operations.schedule, daemon=True).start()
    threading.Thread(target=operations.schedule_acl_statistics, daemon=True).start()
    serve(app, host='0.0.0.0', port=3000, threads=6)


if __name__ == '__main__':
    main()
