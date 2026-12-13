"""CLI entrypoint for ucp-ap2-mandate-receipt-auditor."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import AuditorError, UcpAp2Auditor, sign_ap2_mandate


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ucp-ap2-mandate-receipt-auditor",
        description="Audit UCP checkout carts against signed AP2 cart & payment mandates.",
    )
    parser.add_argument("--ucp-file", default=None, help="Path to UCP cart JSON file")
    parser.add_argument("--mandates-file", default=None, help="Path to JSON file with cartMandate & paymentMandate")
    parser.add_argument("--inject-price-drift", action="store_true", help="Simulate unit price drift in demo mode")
    parser.add_argument("--demo", action="store_true", help="Run built-in UCP vs AP2 audit demo")
    args = parser.parse_args(argv)

    secret = b"ap2-demo-signing-secret"
    try:
        if args.ucp_file and args.mandates_file:
            ucp_cart = json.loads(Path(args.ucp_file).read_text(encoding="utf-8"))
            mandates = json.loads(Path(args.mandates_file).read_text(encoding="utf-8"))
            cart_mandate = mandates["cartMandate"]
            payment_mandate = mandates["paymentMandate"]
        else:
            cart_mandate = sign_ap2_mandate(
                {
                    "mandateId": "cm_demo_1",
                    "kind": "cart",
                    "merchantId": "merch_acme",
                    "currency": "USD",
                    "expiresAt": 2000.0,
                    "items": [{"sku": "WIDGET-A", "qty": 2, "unitPriceCents": 1500}],
                    "taxCents": 300,
                    "shippingCents": 500,
                    "discountCents": 0,
                    "totalCents": 3800,
                },
                secret=secret,
            )
            payment_mandate = sign_ap2_mandate(
                {
                    "mandateId": "pm_demo_1",
                    "kind": "payment",
                    "cartMandateId": "cm_demo_1",
                    "merchantId": "merch_acme",
                    "currency": "USD",
                    "maxAmountCents": 4000,
                    "expiresAt": 2000.0,
                },
                secret=secret,
            )
            unit_price = 1750 if args.inject_price_drift else 1500
            ucp_cart = {
                "sessionId": "ucp_demo_1",
                "merchantId": "merch_acme",
                "currency": "USD",
                "items": [{"sku": "WIDGET-A", "qty": 2, "unitPriceCents": unit_price}],
                "taxCents": 300,
                "shippingCents": 500,
                "discountCents": 0,
                "totalCents": (2 * unit_price) + 800,
            }

        verdict = UcpAp2Auditor(hmac_secret=secret).audit(ucp_cart, cart_mandate, payment_mandate, now=1000.0)
        print(
            json.dumps(
                {
                    "status": verdict.status,
                    "approved": verdict.approved,
                    "receipt_hash": verdict.receipt_hash,
                    "findings": [f.to_dict() for f in verdict.findings],
                },
                indent=2,
            )
        )
        return 0 if verdict.approved else 1
    except (AuditorError, json.JSONDecodeError, KeyError, OSError) as exc:
        msg = exc.message if isinstance(exc, AuditorError) else str(exc)
        print(json.dumps({"status": "FAIL", "error": msg}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
