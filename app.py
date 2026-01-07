from flask import Flask, jsonify
from services.iam_scanner import IAMScanner
from services.policy_analyzer import PolicyAnalyzer

app = Flask(__name__)

scanner = IAMScanner()
analyzer = PolicyAnalyzer()

@app.route("/scan", methods=["GET"])
def scan_account():
    roles = scanner.list_roles()
    findings = []

    for role in roles:
        policies = scanner.get_attached_policies(role)
        for policy in policies:
            analysis = analyzer.analyze(policy)
            if analysis["over_permissive"]:
                findings.append({
                    "role": role,
                    "policy": policy["PolicyName"],
                    "issues": analysis["issues"],
                    "recommendation": analysis["recommendation"]
                })

    return jsonify({
        "summary": f"{len(findings)} risky policies detected",
        "findings": findings
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)