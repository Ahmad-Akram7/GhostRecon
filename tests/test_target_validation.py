import unittest

from target_validation import is_valid_ip_or_domain


class TargetValidationTests(unittest.TestCase):
    def test_accepts_valid_ipv4_addresses(self):
        for target in ("192.168.1.1", "0.0.0.0", "255.255.255.255"):
            with self.subTest(target=target):
                self.assertTrue(is_valid_ip_or_domain(target))

    def test_rejects_out_of_range_ipv4_octets(self):
        for target in ("256.1.1.1", "192.168.1.999", "999.999.999.999"):
            with self.subTest(target=target):
                self.assertFalse(is_valid_ip_or_domain(target))

    def test_accepts_valid_domains(self):
        for target in (
            "example.com",
            "scan.example.org",
            "sub-domain.example.co.uk",
            "example.xn--p1ai",
            "example.com.",
        ):
            with self.subTest(target=target):
                self.assertTrue(is_valid_ip_or_domain(target))

    def test_rejects_malformed_domains(self):
        for target in (
            "example", "-example.com", "example-.com", "example..com",
            "example.c", "example.123", "exa_mple.com", "example .com",
            "example.com..",
        ):
            with self.subTest(target=target):
                self.assertFalse(is_valid_ip_or_domain(target))

    def test_rejects_non_string_and_surrounding_whitespace(self):
        for target in (None, 123, " example.com", "example.com ", ""):
            with self.subTest(target=target):
                self.assertFalse(is_valid_ip_or_domain(target))

    def test_rejects_ipv6_and_cidr_not_supported_by_prompt(self):
        for target in ("2001:db8::1", "192.168.1.0/24"):
            with self.subTest(target=target):
                self.assertFalse(is_valid_ip_or_domain(target))


if __name__ == "__main__":
    unittest.main()
