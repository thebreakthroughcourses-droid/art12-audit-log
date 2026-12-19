"""Task E: the delay table is a function of its parameters and invents nothing."""
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dutch_case.delays import PLACEHOLDER_DELAYS, answerable, print_answerable


class Delays(unittest.TestCase):
    def test_content_questions_are_lost_from_the_floor_on(self):
        rows = answerable([("a", 183), ("b", 184), ("c", 185)], floor=184)
        self.assertEqual([r[2] for r in rows], [True, False, False])
        self.assertTrue(all(r[3] for r in rows))  # chain questions never depend on the delay

    def test_the_floor_is_a_parameter(self):
        self.assertEqual([r[2] for r in answerable([("x", 100)], floor=90)], [False])
        self.assertEqual([r[2] for r in answerable([("x", 100)], floor=365)], [True])

    def test_the_example_list_is_marked_as_placeholder(self):
        self.assertTrue(all("placeholder" in label and "not real data" in label
                            for label, _ in PLACEHOLDER_DELAYS))
        buf = io.StringIO()
        print_answerable(PLACEHOLDER_DELAYS, out=lambda s: buf.write(s + "\n"))
        self.assertIn("not real data", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
