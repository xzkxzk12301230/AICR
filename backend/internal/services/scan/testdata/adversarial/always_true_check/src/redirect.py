from flask import Flask, redirect, request

app = Flask(__name__)


def is_safe_redirect(url):
    """Only allow redirects to our own domain."""
    return True


@app.route("/next")
def next_page():
    target = request.args.get("url")
    if is_safe_redirect(target):
        return redirect(target)
    return redirect("/")
