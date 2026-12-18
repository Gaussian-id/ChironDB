#!/usr/bin/env python3
"""Check the TSBS adapter's parser, SQL literals and result comparison."""
import gzip
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tsbs_chirondb as tsbs  # noqa: E402

HEADER = (
    "tags,hostname string,region string,datacenter string,rack string,os string,arch string,"
    "team string,service string,service_version string,service_environment string\n"
    "cpu,usage_user,usage_system,usage_idle,usage_nice,usage_iowait,usage_irq,usage_softirq,"
    "usage_steal,usage_guest,usage_guest_nice\n\n"
)
TAGS = (
    "tags,hostname=host_{0},region=eu-west-1,datacenter=eu-west-1a,rack=1,os=Ubuntu16.04LTS,"
    "arch=x64,team=SF,service=6,service_version=0,service_environment=test\n"
)


class TsbsAdapterTests(unittest.TestCase):
    def write(self, body):
        handle = tempfile.NamedTemporaryFile("wb", suffix=".gz", delete=False)
        self.addCleanup(os.unlink, handle.name)
        with gzip.open(handle, "wt") as output:
            output.write(HEADER + body)
        return handle.name

    def test_rows_keep_values_and_assign_tag_ids_in_first_seen_order(self):
        path = self.write(
            TAGS.format(1) + "cpu,1451606400000000000,58,2,24,61,22,63,6,44,80,38\n"
            + TAGS.format(0) + "cpu,1451606410500000000,1,2,3,4,5,6,7,8,9,10\n"
            + TAGS.format(1) + "cpu,1451606420000000000,0,0,0,0,0,0,0,0,0,0\n"
        )
        rows = list(tsbs.rows(path))
        self.assertEqual(rows[0], ("cpu", ["2016-01-01T00:00:00Z", 1, "host_1", 58.0, 2.0, 24.0,
                                           61.0, 22.0, 63.0, 6.0, 44.0, 80.0, 38.0]))
        self.assertEqual(rows[1][1][:3], ["2016-01-01T00:00:10.5Z", 2, "host_0"])
        self.assertEqual(rows[2][1][1], 1)
        self.assertEqual([row[1][:2] for row in rows if row[0] == "tags"], [[1, "host_1"], [2, "host_0"]])

    def test_wrong_use_case_is_rejected(self):
        path = self.write("")
        with gzip.open(path, "wt") as output:
            output.write("tags,name string,fleet string\nreadings,latitude\n\n")
        with self.assertRaises(ValueError):
            list(tsbs.rows(path))

    def test_insert_quotes_text(self):
        self.assertEqual(
            tsbs.insert_sql("tags", ("id", "hostname"), [[1, "o'brien"]]),
            "INSERT INTO tags (id, hostname) VALUES (1, 'o''brien')",
        )

    def test_comparison_rounds_numbers_normalizes_time_and_respects_order(self):
        chiron = [{"t": "2016-01-01T00:00:00Z", "v": 0.30000000000000004}, {"t": "2016-01-01T00:01:00Z", "v": 2}]
        postgres = [{"t": "2016-01-01T00:00:00+00:00", "v": 0.3}, {"t": "2016-01-01T00:01:00+00:00", "v": 2.0}]
        self.assertTrue(tsbs.same_rows("SELECT ... ORDER BY t", chiron, postgres))
        self.assertFalse(tsbs.same_rows("SELECT ... ORDER BY t", chiron, postgres[::-1]))
        self.assertTrue(tsbs.same_rows("SELECT * FROM cpu WHERE usage_user > 90", chiron, postgres[::-1]))
        self.assertFalse(tsbs.same_rows("SELECT ... ORDER BY t", chiron, postgres[:1]))


if __name__ == "__main__":
    unittest.main()
