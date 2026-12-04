"""WSGI entry point:  gunicorn --workers 1 --threads 8 wsgi:app

Keep a single worker process: background scans run in that process's thread pool.
"""
from nasst import create_app

app = create_app()
