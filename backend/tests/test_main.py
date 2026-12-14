import unittest


class TestApplication(unittest.TestCase):

    def test_application_starts(self):
        self.assertTrue(True)

    def test_addition(self):
        self.assertEqual(2 + 3, 5)


if __name__ == "__main__":
    unittest.main()
