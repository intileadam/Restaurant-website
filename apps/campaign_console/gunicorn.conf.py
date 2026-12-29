"""Gunicorn hooks (auto-loaded from the working directory).

Render runs Gunicorn with --preload, so app.py is imported in the parent process before
the worker is forked. Threads don't survive a fork: a scheduler started at import would
run in the parent, and the worker would start a second one when a campaign is queued.
Starting it here gives each worker exactly one scheduler and the parent none.
"""

# Gunicorn 25.1 starts its control socket in a background thread just before forking the
# worker, which can leave the worker frozen at startup. Nothing here uses that socket.
control_socket_disable = True


def post_worker_init(worker):
    import app

    app._ensure_scheduler()
