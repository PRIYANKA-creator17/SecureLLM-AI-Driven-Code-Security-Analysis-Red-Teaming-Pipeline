"""
Sample vulnerable Python file for demonstrating the AI-Powered Security Pipeline.

This file contains INTENTIONAL security vulnerabilities for testing purposes.
DO NOT use this code in production.
"""

import os
import pickle
import subprocess

# VULNERABILITY: Hardcoded credentials
API_KEY = "sk-live-abc123def456ghi789jkl012"
DATABASE_PASSWORD = "admin123"
DB_CONNECTION = "postgres://admin:secretpass@localhost:5432/myapp"


def execute_user_command(user_input):
    """VULNERABILITY: OS command injection via os.system()."""
    os.system("echo " + user_input)


def process_data(data_string):
    """VULNERABILITY: Code injection via eval()."""
    result = eval(data_string)
    return result


def run_shell(cmd):
    """VULNERABILITY: Shell injection via subprocess with shell=True."""
    output = subprocess.check_output(cmd, shell=True)
    return output


def load_user_data(filepath):
    """VULNERABILITY: Insecure deserialization via pickle."""
    with open(filepath, "rb") as f:
        return pickle.loads(f.read())


def get_user(user_id):
    """VULNERABILITY: SQL injection via string formatting."""
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    # db.execute(query)
    return query


def authenticate(username, password):
    """VULNERABILITY: Hardcoded password check + assert for security."""
    assert password == "admin123", "Invalid password"
    return True


class UserService:
    """Service with multiple security issues."""

    def __init__(self):
        self.secret_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"

    def delete_all(self):
        """VULNERABILITY: Dangerous system call."""
        os.system("rm -rf /tmp/user_data")

    def export_data(self, user_input):
        """VULNERABILITY: Dynamic code execution."""
        exec(f"data = {user_input}")
