from flask import Flask, render_template, request, redirect, url_for, flash
import os
import requests


def _public_http():
    """A ``requests`` session that only reaches public addresses.

    The URL and every redirect target must be http(s) without credentials and resolve only to public addresses
    (not loopback, private, link-local or cloud metadata, reserved or multicast, also inside an IPv6 form); each
    connection then goes to an address that was checked, so DNS rebinding cannot swap in an internal one, trying
    them in the resolver's order as requests does when one cannot be reached.  TLS still verifies the host name.
    A refused destination raises ``ValueError``.  The session closes after its request.
    """
    import ipaddress
    import socket
    from urllib.parse import urljoin, urlsplit

    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import ConnectTimeoutError

    def public(address):
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        forms = [ip]
        if ip.version == 6:
            forms += [x for x in (ip.ipv4_mapped, ip.sixtofour) if x is not None] + list(ip.teredo or ())
            if ip in ipaddress.ip_network("64:ff9b::/96"):
                forms.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        return all(x.is_global and not (x.is_multicast or x.is_reserved or x.is_private) for x in forms)

    def resolve(host, port):
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise ValueError("outbound host cannot be resolved")
        if not infos or not all(public(str(info[4][0])) for info in infos):
            raise ValueError("outbound host resolves to a non-public address")
        return list(dict.fromkeys(str(info[4][0]) for info in infos))

    def check(url):
        text = str(url)
        parts = urlsplit(text)
        try:
            port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        except ValueError:
            raise ValueError("outbound URL has an invalid port")
        if (parts.scheme.lower() not in ("http", "https") or not parts.hostname or "@" in parts.netloc
                or any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\" for ch in text)):
            raise ValueError("outbound URL is not allowed")
        resolve(parts.hostname.rstrip(".").encode("idna").decode("ascii"), port)

    def connect(connection, base):
        host = connection._dns_host
        addresses = resolve(host, connection.port)
        try:
            for address in addresses[:-1]:
                connection._dns_host = address
                try:
                    return base._new_conn(connection)
                except ConnectTimeoutError:        # refused too: the next checked address, as requests does
                    pass
            connection._dns_host = addresses[-1]
            return base._new_conn(connection)
        finally:
            connection._dns_host = host

    class Http(HTTPConnection):
        def _new_conn(self):
            return connect(self, HTTPConnection)

    class Https(HTTPSConnection):
        def _new_conn(self):
            return connect(self, HTTPSConnection)

    class Adapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            HTTPAdapter.init_poolmanager(self, *args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = {
                "http": type("HttpPool", (HTTPConnectionPool,), {"ConnectionCls": Http}),
                "https": type("HttpsPool", (HTTPSConnectionPool,), {"ConnectionCls": Https})}

    class Session(requests.Session):
        def request(self, method, url, *args, **kwargs):
            check(url)
            try:
                return requests.Session.request(self, method, url, *args, **kwargs)
            finally:
                self.close()

        def get_redirect_target(self, response):
            target = requests.Session.get_redirect_target(self, response)
            if target:
                check(urljoin(response.url, target))
            return target

    session = Session()
    session.mount("http://", Adapter())
    session.mount("https://", Adapter())
    return session


app = Flask(__name__)
app.secret_key = "your_secret_key_here"  # Required for flash messages


@app.route("/")
def index():
    return render_template("index.html")


# Lab 1: File Reading SSRF
@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        file = request.form.get("blog")
        try:
            # Vulnerable implementation - allows directory traversal
            file_path = os.path.join(os.path.dirname(__file__), file)
            with open(file_path, "r") as f:
                blog_content = f.read()
            flash("Success! Keep exploring...", "success")
            return render_template("lab1.html", blog=blog_content)
        except:
            return render_template("lab1.html", blog="No blog found")
    return render_template("lab1.html", blog="Read Blog About SSRF")


# Lab 2: URL SSRF with localhost check
@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "POST":
        url = request.form.get("url")
        try:
            response = _public_http().get(url)
            flash("Successfully fetched URL!", "success")
            return render_template("lab2.html", response=response.text)
        except:
            return render_template("lab2.html", error="Invalid URL")
    return render_template("lab2.html")


def get_client_ip(request):
    """Get client IP from request"""
    if "X-Forwarded-For" in request.headers:
        return request.headers.get("X-Forwarded-For").split(",")[0]
    return request.remote_addr


# Internal endpoint for Lab 2
@app.route("/internal")
def internal():
    client_ip = get_client_ip(request)
    if client_ip == "127.0.0.1":
        return render_template("internal.html")
    return render_template("internal.html", access_denied=True)

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
