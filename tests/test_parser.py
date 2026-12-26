
import unittest
from src.parser import parse_csv


class TestLogParser(unittest.TestCase):

    def test_valid_logs(self):
        valid, invalid = parse_csv("data/sample_logs.csv")

        self.assertEqual(len(valid), 11)
        self.assertEqual(len(invalid), 0)

    def test_malformed_logs(self):
        valid, invalid = parse_csv("data/malformed_logs.csv")

        self.assertEqual(len(valid), 1)
        self.assertEqual(len(invalid), 2)


if __name__ == "__main__":
    unittest.main()
