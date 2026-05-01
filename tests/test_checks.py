import unittest

from it_ops_healthcheck.checks import summarize, validate_inventory


class ValidateInventoryTest(unittest.TestCase):
    def test_secure_inventory_has_no_failures(self):
        inventory = {
            "assets": [
                {
                    "name": "api-01",
                    "environment": "prod",
                    "segment": "dmz",
                    "criticality": "high",
                    "services": [
                        {
                            "name": "api",
                            "port": 443,
                            "protocol": "https",
                            "public": True,
                            "auth_required": True,
                            "tls_required": True,
                            "stores_data": False,
                            "backup_required": False,
                        }
                    ],
                }
            ]
        }

        findings = validate_inventory(inventory)
        summary = summarize(findings)

        self.assertEqual(summary.get("FAIL", 0), 0)
        self.assertGreater(summary.get("OK", 0), 0)

    def test_public_http_without_auth_or_tls_fails(self):
        inventory = {
            "assets": [
                {
                    "name": "web-01",
                    "environment": "prod",
                    "segment": "dmz",
                    "criticality": "high",
                    "services": [
                        {
                            "name": "web",
                            "port": 80,
                            "protocol": "http",
                            "public": True,
                            "auth_required": False,
                            "tls_required": False,
                            "stores_data": False,
                            "backup_required": False,
                        }
                    ],
                }
            ]
        }

        findings = validate_inventory(inventory)
        checks = {finding.check for finding in findings}

        self.assertIn("public-service-tls", checks)
        self.assertIn("public-service-auth", checks)
        self.assertIn("public-port", checks)

    def test_public_database_fails(self):
        inventory = {
            "assets": [
                {
                    "name": "db-01",
                    "environment": "prod",
                    "segment": "private-db",
                    "criticality": "critical",
                    "services": [
                        {
                            "name": "postgres",
                            "port": 5432,
                            "protocol": "postgresql",
                            "public": True,
                            "auth_required": True,
                            "tls_required": True,
                            "stores_data": True,
                            "backup_required": False,
                        }
                    ],
                }
            ]
        }

        findings = validate_inventory(inventory)
        checks = {finding.check for finding in findings}

        self.assertIn("sensitive-public-service", checks)
        self.assertIn("backup", checks)


if __name__ == "__main__":
    unittest.main()
