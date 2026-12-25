from flask import Flask, render_template, request, make_response, send_from_directory
import base64
import pickle
import os
from dataclasses import dataclass
from pathlib import Path


def _restricted_unpickle(source, allowed=()):
    """Unpickle ``source`` (bytes or a binary file) refusing every global that is not explicitly allowed."""
    import io
    import pickle
    import sys

    permitted = {
        (module, name)
        for module in ("builtins", "__builtin__")
        for name in ("set", "frozenset", "bytearray", "complex")
    }
    permitted.update({
        ("_codecs", "encode"), ("collections", "OrderedDict"), ("datetime", "datetime"), ("datetime", "date"),
        ("datetime", "time"), ("datetime", "timedelta"), ("datetime", "timezone"), ("decimal", "Decimal"),
        ("uuid", "UUID"),
    })
    permitted.update(tuple(item) for item in allowed)

    class _Unpickler(pickle.Unpickler):
        def find_class(self, module, name):
            if (module, name) in permitted:
                return super().find_class(module, name)
            # a class pickles under the module that defines it (pathlib.Path is pathlib._local.Path since
            # Python 3.13): allowed when an allowed name already resolves to that very object; nothing new is
            # imported for it
            for allowed_module, allowed_name in permitted:
                if allowed_name == name and module.startswith(allowed_module + ".") and module in sys.modules:
                    target = getattr(sys.modules.get(allowed_module), allowed_name, None)
                    if target is not None and getattr(sys.modules[module], name, None) is target:
                        return target
            raise pickle.UnpicklingError("global %s.%s is not allowed" % (module, name))

    stream = source if hasattr(source, "read") else io.BytesIO(source)
    return _Unpickler(stream).load()


app = Flask(__name__)
app.config["SECRET_KEY"] = "your-secret-key-here"


# For Lab 1 - Pickle Deserialization
@dataclass
class TestUser:
    admin: int = 0


# Create the initial pickled user data
pickled_user = pickle.dumps(TestUser())
encoded_user = base64.b64encode(pickled_user)


@app.route("/")
def index():
    """Description page explaining Software and Data Integrity Failures"""
    return render_template("index.html")


@app.route("/lab1")
def lab1():
    """Lab 1: Insecure Deserialization"""
    response = render_template("lab1.html", message="Only Admins can see this page")
    token = request.cookies.get("token")

    if token is None:
        token = encoded_user
        response = make_response(
            render_template("lab1.html", message="Only Admins can see this page")
        )
        response.set_cookie(key="token", value=token.decode("utf-8"))
    else:
        try:
            token = base64.b64decode(token)
            admin = _restricted_unpickle(token, 
            ((__name__, "TestUser"),))  # Intentionally vulnerable to pickle deserialization
            if admin.admin == 1:
                response = render_template(
                    "lab1.html", message="Welcome Admin, SECRETKEY:ADMIN123"
                )
        except Exception as e:
            response = render_template("lab1.html", error=str(e))

    return response


@app.route("/lab2")
def lab2():
    """Lab 2: Software Supply Chain Attack"""
    username = request.args.get("username", "")
    if username:
        # Intentionally vulnerable to XSS that can modify download link
        return render_template("lab2.html", username=username, success=True)
    return render_template("lab2.html")


@app.route("/download/<path:filename>")
def serve_file(filename):
    """Serve static files with forced download"""
    return send_from_directory(
        "static", filename, as_attachment=True, download_name=filename
    )

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    # Ensure static files exist
    static_dir = Path("./static")
    static_dir.mkdir(exist_ok=True)

    # Create sample files for lab2
    with open(static_dir / "real.txt", "w") as f:
        f.write("Congratulations! You downloaded the real file.")

    with open(static_dir / "fake.txt", "w") as f:
        f.write("This is a fake file that could contain malicious code.")

    app.run(host="0.0.0.0", port=5011, debug=True)
