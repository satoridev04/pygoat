from flask import Flask, render_template, request


def _safe_arithmetic(value):
    """Evaluate an arithmetic expression of numbers (``7*7``, ``(1+2)/3``, ``-2**3``) as ``eval`` would, and nothing
    else: names, calls, attributes, strings and other operators raise ``ValueError``; so do outsized results."""
    import ast
    import operator
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8")
    if not isinstance(value, str):
        raise TypeError("expected text, got %s" % type(value).__name__)
    if len(value) > 1000:
        raise ValueError("expression is too long")
    binary = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
              ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow}
    unary = {ast.UAdd: operator.pos, ast.USub: operator.neg}

    def evaluate(node, depth):
        if depth > 50:
            raise ValueError("expression is nested too deeply")
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            result = node.value
        elif isinstance(node, ast.UnaryOp) and type(node.op) in unary:
            result = unary[type(node.op)](evaluate(node.operand, depth + 1))
        elif isinstance(node, ast.BinOp) and type(node.op) in binary:
            left, right = evaluate(node.left, depth + 1), evaluate(node.right, depth + 1)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent is too large")
            result = binary[type(node.op)](left, right)
        else:
            raise ValueError("only numbers and arithmetic operators are evaluated")
        if isinstance(result, int) and result.bit_length() > 4096:
            raise ValueError("result is too large")
        return result

    return evaluate(ast.parse(value.strip(), mode="eval").body, 0)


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
        output = _safe_arithmetic(expression)
    return render_template("lab2.html", output=str(output))


@app.route("/health")
def health_check():
    return "OK", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5013)
