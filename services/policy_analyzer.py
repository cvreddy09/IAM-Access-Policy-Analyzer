import boto3
import json

class PolicyAnalyzer:
    def __init__(self):
        self.client = boto3.client("iam")

    def analyze(self, policy):
        policy_arn = policy["PolicyArn"]
        version = self._get_default_version(policy_arn)
        document = self._get_policy_document(policy_arn, version)

        issues = []
        for statement in document.get("Statement", []):
            actions = statement.get("Action", [])
            resources = statement.get("Resource", [])

            if self._is_wildcard(actions):
                issues.append("Wildcard action detected")

            if self._is_wildcard(resources):
                issues.append("Wildcard resource detected")

        return {
            "over_permissive": len(issues) > 0,
            "issues": issues,
            "recommendation": self._recommend(document) if issues else None
        }

    def _get_default_version(self, arn):
        policy = self.client.get_policy(PolicyArn=arn)
        return policy["Policy"]["DefaultVersionId"]

    def _get_policy_document(self, arn, version):
        version_data = self.client.get_policy_version(
            PolicyArn=arn,
            VersionId=version
        )
        return version_data["PolicyVersion"]["Document"]

    def _is_wildcard(self, value):
        if isinstance(value, list):
            return "*" in value or any(v.endswith(":*") for v in value)
        return value == "*"

    def _recommend(self, document):
        return (
            "Replace wildcard actions/resources with service-specific "
            "actions and scoped ARNs based on CloudTrail usage."
        )