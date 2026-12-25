# Two lines on top, so that every line below moves.
# Nothing else changes.
from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    """The same vulnerable line twice in one route"""
    output = ""
    if request.method == "POST":
        expression = request.form.get("val", "")
        if request.form.get("mode") == "short":
            output = eval(expression)
        else:
            output = eval(expression)
            output = f"{expression} = {output}"
    return render_template("lab2.html", output=str(output))


@app.route("/lab3", methods=["GET", "POST"])
def lab3():
    """And once more in another route"""
    output = ""
    if request.method == "POST":
        expression = request.form.get("val", "")
        output = eval(expression)
    return render_template("lab2.html", output=str(output))


@app.route("/health")
def health_check():
    return "OK", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5013)
