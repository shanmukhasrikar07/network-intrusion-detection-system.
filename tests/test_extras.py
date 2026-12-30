import os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app
from nids import firewall


class TestExtras(unittest.TestCase):
    def test_block_and_unblock(self):
        c, h = app.app.test_client(), {"X-NIDS": "1"}
        with mock.patch.object(firewall.subprocess, "run", return_value=mock.Mock(returncode=0)):
            self.assertEqual(c.post("/api/block/203.0.113.9").status_code, 403)
            self.assertEqual(c.post("/api/block/127.0.0.1", headers=h).status_code, 400)
            self.assertEqual(c.post("/api/block/abc", headers=h).status_code, 400)
            self.assertEqual(c.post("/api/block/203.0.113.9", headers=h).status_code, 200)
            self.assertIn("203.0.113.9", firewall.BLOCKED)
            self.assertEqual(c.post("/api/unblock/203.0.113.9", headers=h).status_code, 200)
            self.assertFalse(firewall.BLOCKED)

    def test_csv_export(self):
        r = app.app.test_client().get("/api/export")
        self.assertTrue(r.text.startswith("time,type,severity"))


if __name__ == "__main__":
    unittest.main()
