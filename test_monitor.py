import unittest
from collections import namedtuple
from types import SimpleNamespace
from unittest.mock import Mock

from monitor import display, snapshot


class MonitorTests(unittest.TestCase):
    def test_sample(self):
        address = namedtuple("Address", "ip port")
        def conn(status, port):
            return SimpleNamespace(status=status, laddr=address("127.0.0.1", 5000),
                                   raddr=address("192.0.2.1", port))
        api = SimpleNamespace(CONN_ESTABLISHED="ESTABLISHED", CONN_NONE="NONE", Error=PermissionError)
        root, child = Mock(pid=1), Mock(pid=2)
        root.children.return_value = [child]
        child.children.return_value = []
        root.net_connections.return_value = [conn("ESTABLISHED", 443), conn("LISTEN", 80)]
        child.net_connections.return_value = [conn("NONE", 53)]
        rows, partial = snapshot([root, child], api)
        self.assertFalse(partial)
        self.assertEqual({r[1] for r in rows}, {"TCP", "UDP"})
        child.net_connections.assert_called_once()
        for row in rows:
            self.assertNotIn("192.0.2.1", display(row, False))
            self.assertNotIn("127.0.0.1", display(row, True))
            self.assertIn("192.0.2.1", display(row, True))
        child.net_connections.side_effect = PermissionError
        rows, partial = snapshot([root], api)
        self.assertTrue(partial)
        self.assertEqual(len(rows), 1)
