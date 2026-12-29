"""Gunicorn hooks (auto-loaded from the working directory).

Render runs Gunicorn with --preload, so app.py is imported in the parent process before
the worker is forked. Threads don't survive a fork: a scheduler started at import would
run in the parent, and the worker would start a second one when a campaign is queued.
Starting it here gives each worker exactly one scheduler and the parent none.
"""


def post_worker_init(worker):
    import app

    app._ensure_scheduler()
