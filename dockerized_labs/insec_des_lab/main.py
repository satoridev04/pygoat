from flask import Flask, render_template, request, make_response
import pickle
import base64
from dataclasses import dataclass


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


@dataclass
class User:
    username: str
    is_admin: bool = False

    def __reduce__(self):
        # Intentionally vulnerable __reduce__ method to match PyGoat
        return (User, (self.username, self.is_admin))


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/serialize", methods=["POST"])
def serialize_data():
    username = request.form.get("username", "guest")
    # Create regular user with admin=False
    user = User(username=username, is_admin=False)
    # Match PyGoat's serialization format
    serialized = base64.b64encode(pickle.dumps(user)).decode()
    return render_template("result.html", serialized=serialized)


@app.route("/deserialize", methods=["POST"])
def deserialize_data():
    try:
        serialized_data = request.form.get("serialized_data", "")
        decoded_data = base64.b64decode(serialized_data)
        # Intentionally vulnerable deserialization, matching PyGoat
        user = _restricted_unpickle(decoded_data, ((__name__, "User"),))

        if isinstance(user, User):
            if user.is_admin:
                message = f"Welcome Admin {user.username}! Here's the secret admin content: ADMIN_KEY_123"
            else:
                message = (
                    f"Welcome {user.username}. Only admins can see the secret content."
                )
        else:
            message = "Invalid user data"

        return render_template("result.html", message=message)
    except Exception as e:
        return render_template("result.html", message=f"Error: {str(e)}")

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)