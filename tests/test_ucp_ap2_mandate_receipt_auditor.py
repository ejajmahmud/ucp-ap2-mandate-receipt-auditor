"""Unit tests for ucp_ap2_mandate_receipt_auditor."""
import io
import json
import unittest
from contextlib import redirect_stdout

from ucp_ap2_mandate_receipt_auditor import UcpAp2Auditor, sign_ap2_mandate
from ucp_ap2_mandate_receipt_auditor.cli import main


class TestUcpAp2MandateReceiptAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = b"test-ap2-secret"
        self.auditor = UcpAp2Auditor(hmac_secret=self.secret)
        self.cart_mandate = sign_ap2_mandate(
            {
                "mandateId": "cm_1",
                "merchantId": "merch_1",
                "currency": "USD",
                "expiresAt": 500.0,
                "items": [
                    {"sku": "SKU-A", "qty": 1, "unitPriceCents": 2000},
                    {"sku": "SKU-B", "qty": 2, "unitPriceCents": 500},
                ],
                "taxCents": 300,
                "shippingCents": 200,
                "discountCents": 100,
                "totalCents": 3400,
            },
            secret=self.secret,
        )
        self.payment_mandate = sign_ap2_mandate(
            {
                "mandateId": "pm_1",
                "cartMandateId": "cm_1",
                "merchantId": "merch_1",
                "currency": "USD",
                "maxAmountCents": 3500,
                "expiresAt": 500.0,
            },
            secret=self.secret,
        )

    def test_clean_audit_passes(self) -> None:
        ucp = {
            "sessionId": "s1",
            "merchantId": "merch_1",
            "currency": "USD",
            "items": [
                {"sku": "SKU-A", "qty": 1, "unitPriceCents": 2000},
                {"sku": "SKU-B", "qty": 2, "unitPriceCents": 500},
            ],
            "taxCents": 300,
            "shippingCents": 200,
            "discountCents": 100,
            "totalCents": 3400,
        }
        v = self.auditor.audit(ucp, self.cart_mandate, self.payment_mandate, now=100.0)
        self.assertTrue(v.approved)
        self.assertEqual(v.status, "PASS")
        self.assertEqual(len(v.findings), 0)

    def test_flags_sku_price_tax_currency_merchant_and_sig_drift(self) -> None:
        tampered_cm = dict(self.cart_mandate)
        tampered_cm["signature"] = "hmac-sha256:0000"
        ucp = {
            "sessionId": "s2",
            "merchantId": "merch_evil",
            "currency": "EUR",
            "items": [
                {"sku": "SKU-A", "qty": 1, "unitPriceCents": 2100},
                {"sku": "SKU-NEW", "qty": 1, "unitPriceCents": 500},
            ],
            "taxCents": 999,
            "shippingCents": 200,
            "discountCents": 100,
            "totalCents": 4000,
        }
        v = self.auditor.audit(ucp, tampered_cm, self.payment_mandate, now=600.0)
        self.assertFalse(v.approved)
        codes = {f.code for f in v.findings}
        self.assertIn("INVALID_CART_MANDATE_SIG", codes)
        self.assertIn("MANDATE_EXPIRED", codes)
        self.assertIn("MERCHANT_DRIFT", codes)
        self.assertIn("CURRENCY_DRIFT", codes)
        self.assertIn("UNIT_PRICE_DRIFT", codes)
        self.assertIn("UNEXPECTED_SKU", codes)
        self.assertIn("MISSING_SKU", codes)
        self.assertIn("TAX_DRIFT", codes)
        self.assertIn("PAYMENT_CAP_EXCEEDED", codes)

    def test_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "PASS")

        buf_fail = io.StringIO()
        with redirect_stdout(buf_fail):
            fail_rc = main(["--demo", "--inject-price-drift"])
        self.assertEqual(fail_rc, 1)
        self.assertEqual(json.loads(buf_fail.getvalue())["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
