import time
import unittest

from guardianfx.security import (
    ApiError,
    RateLimiter,
    can,
    hash_password,
    sign_token,
    verify_password,
    verify_token,
)


class PasswordTests(unittest.TestCase):
    def test_round_trip_and_rejection(self):
        stored = hash_password("correct horse battery")
        self.assertTrue(verify_password("correct horse battery", stored))
        self.assertFalse(verify_password("wrong password", stored))
        self.assertEqual(stored.split("$")[0], "scrypt")

    def test_short_password_is_refused_with_a_reason(self):
        with self.assertRaises(ValueError) as caught:
            hash_password("short")
        self.assertIn("at least 10", str(caught.exception))

    def test_malformed_store_does_not_crash(self):
        self.assertFalse(verify_password("anything", "not-a-hash"))
        self.assertFalse(verify_password("anything", ""))


class TokenTests(unittest.TestCase):
    secret = "unit-test-secret"

    def test_round_trip(self):
        token = sign_token({"sub": "u-1", "role": "admin", "typ": "access"}, self.secret, 60)
        claims = verify_token(token, self.secret)
        self.assertEqual(claims["sub"], "u-1")
        self.assertIn("exp", claims)
        self.assertIn("jti", claims)

    def test_tampered_payload_is_rejected(self):
        token = sign_token({"sub": "u-1", "role": "user", "typ": "access"}, self.secret, 60)
        head, payload, signature = token.split(".")
        tampered = f"{head}.{payload[:-2]}AA.{signature}"
        with self.assertRaises(ApiError) as caught:
            verify_token(tampered, self.secret)
        self.assertEqual(caught.exception.status, 401)

    def test_wrong_secret_is_rejected(self):
        token = sign_token({"sub": "u-1", "typ": "access"}, self.secret, 60)
        with self.assertRaises(ApiError):
            verify_token(token, "a-different-secret")

    def test_expired_token_names_expiry(self):
        token = sign_token({"sub": "u-1", "typ": "access"}, self.secret, -1)
        with self.assertRaises(ApiError) as caught:
            verify_token(token, self.secret)
        self.assertEqual(caught.exception.code, "token_expired")

    def test_malformed_token_is_401(self):
        with self.assertRaises(ApiError) as caught:
            verify_token("just-a-string", self.secret)
        self.assertEqual(caught.exception.status, 401)


class RoleTests(unittest.TestCase):
    def test_rank_order(self):
        self.assertTrue(can("superadmin", "admin"))
        self.assertTrue(can("admin", "admin"))
        self.assertFalse(can("user", "admin"))
        self.assertFalse(can("user", "superadmin"))
        self.assertFalse(can("nonsense", "user"))


class RateLimiterTests(unittest.TestCase):
    def test_budget_then_refusal(self):
        limiter = RateLimiter(3, 60)
        for _ in range(3):
            limiter.check("10.0.0.1")
        with self.assertRaises(ApiError) as caught:
            limiter.check("10.0.0.1")
        self.assertEqual(caught.exception.status, 429)
        limiter.check("10.0.0.2")

    def test_window_expires(self):
        limiter = RateLimiter(1, 0.15)
        limiter.check("key")
        time.sleep(0.2)
        limiter.check("key")

    def test_reset_clears_one_key(self):
        limiter = RateLimiter(1, 60)
        limiter.check("a")
        limiter.reset("a")
        limiter.check("a")


if __name__ == "__main__":
    unittest.main()
