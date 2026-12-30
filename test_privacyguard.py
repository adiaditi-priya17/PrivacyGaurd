
import unittest

from main import PrivacySanitizer, luhn_valid


class TestPrivacyGuard(unittest.TestCase):

    def setUp(self):
        self.sanitizer = PrivacySanitizer()

    def test_email_detection(self):

        result = self.sanitizer.sanitize(
            "Contact me at test@example.com"
        )

        self.assertIn(
            "EMAIL",
            result["detected_categories"]
        )

        self.assertNotIn(
            "test@example.com",
            result["sanitized_text"]
        )

    def test_phone_detection(self):

        result = self.sanitizer.sanitize(
            "My number is 9876543210"
        )

        self.assertIn(
            "PHONE",
            result["detected_categories"]
        )

    def test_pan_detection(self):

        result = self.sanitizer.sanitize(
            "PAN: ABCDE1234F"
        )

        self.assertIn(
            "PAN",
            result["detected_categories"]
        )

    def test_aadhaar_detection(self):

        result = self.sanitizer.sanitize(
            "Aadhaar: 1234 5678 9012"
        )

        self.assertIn(
            "AADHAAR",
            result["detected_categories"]
        )

    def test_valid_credit_card(self):

        result = self.sanitizer.sanitize(
            "Card number: 4111111111111111"
        )

        self.assertIn(
            "CREDIT_CARD",
            result["detected_categories"]
        )

    def test_invalid_credit_card(self):

        result = self.sanitizer.sanitize(
            "Card number: 4111111111111112"
        )

        self.assertNotIn(
            "CREDIT_CARD",
            result["detected_categories"]
        )

    def test_luhn_validation(self):

        self.assertTrue(
            luhn_valid("4111111111111111")
        )

        self.assertFalse(
            luhn_valid("4111111111111112")
        )

    def test_false_positive(self):

        result = self.sanitizer.sanitize(
            "Hello, how are you? I am learning Python."
        )

        self.assertEqual(
            result["detected_categories"],
            []
        )

    def test_known_detection_limitation(self):

        result = self.sanitizer.sanitize(
            "My secret project code is BLUE-ORBIT-2026."
        )

        self.assertEqual(
            result["detected_categories"],
            []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
