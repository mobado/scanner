"""Serves the test page inside the check machine and writes down what the page reports."""
import functools
import http.server
import sys
import urllib.parse


class Page(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/say":
            print("CHECK: page:", urllib.parse.unquote(query)[:200], flush=True)
            self.send_response(204)
            self.end_headers()
        else:
            super().do_GET()

    def log_message(self, *args):
        pass


# only this machine itself: protected video needs a page from "localhost"
http.server.ThreadingHTTPServer(("127.0.0.1", 8000), functools.partial(Page, directory=sys.argv[1])).serve_forever()
