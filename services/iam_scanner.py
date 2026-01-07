import boto3

class IAMScanner:
    def __init__(self):
        self.client = boto3.client("iam")

    def list_roles(self):
        paginator = self.client.get_paginator("list_roles")
        roles = []
        for page in paginator.paginate():
            for role in page["Roles"]:
                roles.append(role["RoleName"])
        return roles

    def get_attached_policies(self, role_name):
        response = self.client.list_attached_role_policies(RoleName=role_name)
        self.log.info("adding logger")
        return response.get("AttachedPolicies", [])