"""Tests for Active Directory Inventory Toggle and Reference Image."""
import shutil
import tempfile
import unittest
from pathlib import Path
from app import create_app
from app.inventory_service import get_ad_inventory, get_object_relationships


class TestADInventory(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-key-ad-inventory",
            "USERS_PATH": str(Path(self.tmp_dir) / "users.json"),
        })
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_inventory_counts_and_separation(self):
        """Verify strict category separation, focused counts (17 users, 1 DC computer, 12 focused groups)."""
        inv = get_ad_inventory()
        summary = inv["summary"]

        self.assertEqual(summary["users_count"], 17, "Must contain exactly 17 user objects")
        self.assertEqual(summary["computers_count"], 1, "Must contain exactly 1 supported computer object (DC01)")
        self.assertEqual(summary["groups_count"], 12, "Must contain exactly 12 focused group objects")

        # Verify no cross-category contamination
        for u in inv["users"]:
            self.assertIn("username", u)
            self.assertNotIn("computer_name", u)
            self.assertNotIn("group_name", u)

        for c in inv["computers"]:
            self.assertIn("computer_name", c)
            self.assertNotIn("username", c)
            self.assertNotIn("group_name", c)

        for g in inv["groups"]:
            self.assertIn("group_name", g)
            self.assertNotIn("username", g)
            self.assertNotIn("computer_name", g)

    def test_kingslanding_computer_record(self):
        """Verify only the supported Kingslanding DC01 computer is retained and isolated record is excluded."""
        inv = get_ad_inventory()
        computers = inv["computers"]
        self.assertEqual(len(computers), 1, "Focused inventory must exclude the isolated discovery record")

        # Primary connected DC
        connected = computers[0]
        self.assertIn("sid:S-1-5-21-", connected["id"])
        self.assertEqual(connected["computer_name"], "KINGSLANDING")
        self.assertGreater(connected["incoming_count"], 0)
        self.assertGreater(connected["outgoing_count"], 0)
        self.assertIn("robert.baratheon", connected["admin_users"])
        self.assertIn("cersei.lannister", connected["admin_users"])
        self.assertIn("Small Council", connected["rdp_groups"])
        self.assertTrue(connected["is_connected"])

    def test_user_group_contexts_and_scenarios(self):
        """Verify GOAD Mini reference group contexts and specific permissions."""
        inv = get_ad_inventory()
        users_by_name = {u["username"].lower(): u for u in inv["users"]}

        # Lannisters
        self.assertIn("tywin.lannister", users_by_name)
        self.assertEqual(users_by_name["tywin.lannister"]["context"], "Lannisters")
        self.assertTrue(any("forcechangepassword" in n.lower() for n in users_by_name["tywin.lannister"]["reference_notes"]))

        self.assertIn("jaime.lannister", users_by_name)
        self.assertEqual(users_by_name["jaime.lannister"]["context"], "Lannisters")
        self.assertTrue(any("genericwrite" in n.lower() for n in users_by_name["jaime.lannister"]["reference_notes"]))

        self.assertIn("tyron.lannister", users_by_name)
        self.assertEqual(users_by_name["tyron.lannister"]["context"], "Lannisters")

        # Baratheons
        self.assertIn("robert.baratheon", users_by_name)
        self.assertEqual(users_by_name["robert.baratheon"]["context"], "Baratheon")
        self.assertTrue(users_by_name["robert.baratheon"]["is_domain_admin"])

        self.assertIn("stannis.baratheon", users_by_name)
        self.assertEqual(users_by_name["stannis.baratheon"]["context"], "Baratheon")
        self.assertTrue(any("kingslanding" in n.lower() for n in users_by_name["stannis.baratheon"]["reference_notes"]))

        # Small Council
        self.assertIn("petyer.baelish", users_by_name)
        self.assertEqual(users_by_name["petyer.baelish"]["context"], "Small Council")

        self.assertIn("lord.varys", users_by_name)
        self.assertEqual(users_by_name["lord.varys"]["context"], "Small Council")

    def test_groups_and_cross_forest(self):
        """Verify groups include Seven Kingdoms groups, Domain Admins, and AcrossTheNarrowSea."""
        inv = get_ad_inventory()
        groups_by_name = {g["group_name"]: g for g in inv["groups"]}

        self.assertIn("Domain Admins", groups_by_name)
        self.assertTrue(groups_by_name["Domain Admins"]["is_privileged"])

        self.assertIn("Small Council", groups_by_name)
        self.assertIn("DragonStone", groups_by_name)
        self.assertIn("KingsGuard", groups_by_name)

        # Cross-forest group AcrossTheNarrowSea
        self.assertIn("AcrossTheNarrowSea", groups_by_name)
        narrow_sea = groups_by_name["AcrossTheNarrowSea"]
        self.assertTrue(narrow_sea["is_cross_forest"])

    def test_object_relationship_inspector(self):
        """Verify relationship inspection returns categorized relationships."""
        # Test Kingslanding DC
        rels = get_object_relationships("sid:S-1-5-21-3271125828-2500186544-3151638917-1001")
        self.assertIsNotNone(rels)
        self.assertIn("direct_memberships", rels)
        self.assertIn("administrative", rels)
        self.assertIn("rdp", rels)
        self.assertIn("acls", rels)
        self.assertIn("cross_forest", rels)
        self.assertGreater(len(rels["administrative"]["sources"]), 0)
        self.assertGreater(len(rels["rdp"]["sources"]), 0)
        self.assertGreater(len(rels["acls"]["incoming"]), 0)

        # Test AcrossTheNarrowSea
        inv = get_ad_inventory()
        g_narrow = next(g for g in inv["groups"] if g["group_name"] == "AcrossTheNarrowSea")
        rels_narrow = get_object_relationships(g_narrow["id"])
        self.assertIsNotNone(rels_narrow)
        self.assertGreater(len(rels_narrow["cross_forest"]), 0)

    def test_overview_reconstructed_architecture_diagram(self):
        """Verify Stage 3 Overview page renders the reconstructed SVG architecture diagram with icons and caption."""
        from app.models import User
        from flask_login import login_user
        u = User({"id": "u1", "username": "admin", "role": "administrator", "must_change_password": False, "active": True})
        with self.app.test_request_context("/dashboard/stage3/overview"):
            login_user(u)
            from app.stage3.dashboard import overview
            res = overview()
            html = res if isinstance(res, str) else res.get_data(as_text=True) if hasattr(res, "get_data") else str(res)
            # Reconstructed SVG diagram elements
            self.assertIn("<svg", html)
            self.assertIn("sevenkingdoms.local", html)
            self.assertIn("DC01 - kingslanding", html)
            self.assertIn("192.168.56.10", html)
            self.assertIn("Windows Server 2019", html)
            self.assertIn("sevenkingdoms\\robert.baratheon", html)
            self.assertIn("sevenkingdoms\\cersei.lannister", html)
            self.assertIn("Small Council", html)
            self.assertIn("Baratheon", html)
            self.assertIn("arrow-admin", html)
            self.assertIn("arrow-rdp", html)
            # Required title, caption, and attribution
            self.assertIn("GOAD Mini — Active Directory Environment Structure", html)
            self.assertIn("Reference structure of the GOAD Mini Seven Kingdoms Active Directory environment", html)
            self.assertIn("https://orange-cyberdefense.github.io/GOAD/labs/GOAD-Mini/", html)
            self.assertIn("Orange Cyberdefense", html)

    def test_inventory_page_four_toggles_and_defaults(self):
        """Verify /dashboard/stage3/inventory renders properly with 4 options and defaults to ALL."""
        from app.models import User
        from flask_login import login_user
        u = User({"id": "u1", "username": "admin", "role": "administrator", "must_change_password": False, "active": True})
        with self.app.test_request_context("/dashboard/stage3/inventory"):
            login_user(u)
            from app.stage3.dashboard import inventory
            res = inventory()
            html = res if isinstance(res, str) else res.get_data(as_text=True) if hasattr(res, "get_data") else str(res)
            # Verify 4 selection options
            self.assertIn("All Objects", html)
            self.assertIn("Users", html)
            self.assertIn("Computers", html)
            self.assertIn("Groups", html)
            self.assertIn("tab-btn-all", html)
            self.assertIn("tab-btn-users", html)
            self.assertIn("tab-btn-computers", html)
            self.assertIn("tab-btn-groups", html)
            # Verify records are present
            self.assertIn("tywin.lannister", html)
            self.assertIn("KINGSLANDING", html)
            self.assertIn("Primary Connected DC (DC01)", html)
            self.assertIn("AcrossTheNarrowSea", html)
            self.assertIn("Small Council", html)


if __name__ == "__main__":
    unittest.main()
