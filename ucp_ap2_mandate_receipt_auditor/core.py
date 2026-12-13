"""Core UCP checkout cart vs AP2 signed cart/payment mandate drift auditor."""
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


class AuditorError(Exception):
    """Raised when UCP or AP2 payloads are structurally malformed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AuditFinding:
    """Single drift, signature, arithmetic, or policy violation detected before settlement."""

    code: str
    severity: str
    field: str
    expected: Any
    actual: Any
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "field": self.field,
            "expected": self.expected,
            "actual": self.actual,
            "message": self.message,
        }


@dataclass(frozen=True)
class AuditVerdict:
    """Final settlement audit verdict with deterministic receipt hash."""

    approved: bool
    status: str  # "PASS" or "FAIL"
    session_id: str
    cart_mandate_id: str
    payment_mandate_id: str
    receipt_hash: str
    findings: Tuple[AuditFinding, ...]


def _canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_ap2_mandate(payload: Dict[str, Any], secret: bytes) -> Dict[str, Any]:
    """Attach an HMAC-SHA256 AP2 signature envelope to a mandate payload."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    sig = hmac.new(secret, _canonical_json_bytes(body), hashlib.sha256).hexdigest()
    signed = dict(body)
    signed["signature"] = f"hmac-sha256:{sig}"
    return signed


def verify_ap2_mandate(mandate: Dict[str, Any], secret: bytes) -> bool:
    """Verify HMAC-SHA256 signature on an AP2 mandate."""
    if not isinstance(mandate, dict):
        return False
    sig_str = mandate.get("signature")
    if not isinstance(sig_str, str) or not sig_str.startswith("hmac-sha256:"):
        return False
    provided_hex = sig_str.split(":", 1)[1]
    body = {k: v for k, v in mandate.items() if k != "signature"}
    expected_hex = hmac.new(secret, _canonical_json_bytes(body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided_hex, expected_hex)


def _require_int(obj: Dict[str, Any], key: str) -> int:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise AuditorError("invalid_integer_field", f"Field '{key}' must be integer minor units (cents).")
    return val


def _index_items(items: Any, source_name: str) -> Dict[str, Tuple[int, int]]:
    if not isinstance(items, list) or not items:
        raise AuditorError("invalid_items", f"'{source_name}' must contain a non-empty items list.")
    indexed: Dict[str, Tuple[int, int]] = {}
    for item in items:
        if not isinstance(item, dict) or not str(item.get("sku", "")).strip():
            raise AuditorError("invalid_item", f"Each item in '{source_name}' requires non-empty 'sku'.")
        sku = str(item["sku"]).strip()
        qty = _require_int(item, "qty")
        unit_price = _require_int(item, "unitPriceCents")
        if qty <= 0 or unit_price < 0:
            raise AuditorError("invalid_item_bounds", f"Item '{sku}' has invalid qty/unitPriceCents.")
        if sku in indexed:
            prev_q, prev_p = indexed[sku]
            if prev_p != unit_price:
                raise AuditorError("conflicting_duplicate_sku", f"Duplicate SKU '{sku}' with differing unit prices.")
            indexed[sku] = (prev_q + qty, unit_price)
        else:
            indexed[sku] = (qty, unit_price)
    return indexed


class UcpAp2Auditor:
    """Cross-verifies UCP carts against signed AP2 cart & payment mandates in minor units."""

    def __init__(self, hmac_secret: bytes) -> None:
        if not hmac_secret:
            raise ValueError("hmac_secret must be non-empty.")
        self.hmac_secret = hmac_secret

    def audit(
        self,
        ucp_cart: Dict[str, Any],
        cart_mandate: Dict[str, Any],
        payment_mandate: Dict[str, Any],
        now: float = 0.0,
    ) -> AuditVerdict:
        if not isinstance(ucp_cart, dict) or not isinstance(cart_mandate, dict) or not isinstance(payment_mandate, dict):
            raise AuditorError("invalid_payload", "UCP cart and AP2 mandates must be dicts.")

        findings: List[AuditFinding] = []
        session_id = str(ucp_cart.get("sessionId", ""))
        cm_id = str(cart_mandate.get("mandateId", ""))
        pm_id = str(payment_mandate.get("mandateId", ""))

        if not verify_ap2_mandate(cart_mandate, self.hmac_secret):
            findings.append(AuditFinding("INVALID_CART_MANDATE_SIG", "error", "cart_mandate.signature", "valid", cart_mandate.get("signature"), "AP2 Cart Mandate signature verification failed."))
        if not verify_ap2_mandate(payment_mandate, self.hmac_secret):
            findings.append(AuditFinding("INVALID_PAYMENT_MANDATE_SIG", "error", "payment_mandate.signature", "valid", payment_mandate.get("signature"), "AP2 Payment Mandate signature verification failed."))

        if payment_mandate.get("cartMandateId") != cm_id:
            findings.append(AuditFinding("MANDATE_LINK_MISMATCH", "error", "payment_mandate.cartMandateId", cm_id, payment_mandate.get("cartMandateId"), "Payment mandate does not reference Cart mandate ID."))

        for label, m in (("cart_mandate", cart_mandate), ("payment_mandate", payment_mandate)):
            exp = m.get("expiresAt")
            if not isinstance(exp, (int, float)) or now > float(exp):
                findings.append(AuditFinding("MANDATE_EXPIRED", "error", f"{label}.expiresAt", f">= {now}", exp, f"{label} has expired."))

        ucp_merch = str(ucp_cart.get("merchantId", ""))
        cm_merch = str(cart_mandate.get("merchantId", ""))
        pm_merch = str(payment_mandate.get("merchantId", ""))
        if ucp_merch != cm_merch or ucp_merch != pm_merch:
            findings.append(AuditFinding("MERCHANT_DRIFT", "error", "merchantId", cm_merch, {"ucp": ucp_merch, "payment": pm_merch}, "Merchant ID mismatch across UCP cart and AP2 mandates."))

        ucp_curr = str(ucp_cart.get("currency", "")).upper()
        cm_curr = str(cart_mandate.get("currency", "")).upper()
        pm_curr = str(payment_mandate.get("currency", "")).upper()
        if ucp_curr != cm_curr or ucp_curr != pm_curr:
            findings.append(AuditFinding("CURRENCY_DRIFT", "error", "currency", cm_curr, {"ucp": ucp_curr, "payment": pm_curr}, "Currency mismatch across UCP cart and AP2 mandates."))

        ucp_items = _index_items(ucp_cart.get("items"), "ucp_cart.items")
        cm_items = _index_items(cart_mandate.get("items"), "cart_mandate.items")

        for sku in sorted(set(ucp_items.keys()) | set(cm_items.keys())):
            if sku not in cm_items:
                findings.append(AuditFinding("UNEXPECTED_SKU", "error", f"items.{sku}", None, ucp_items[sku], f"SKU '{sku}' present in UCP cart but absent from Cart Mandate."))
            elif sku not in ucp_items:
                findings.append(AuditFinding("MISSING_SKU", "error", f"items.{sku}", cm_items[sku], None, f"SKU '{sku}' missing from UCP cart."))
            else:
                u_qty, u_price = ucp_items[sku]
                m_qty, m_price = cm_items[sku]
                if u_qty != m_qty:
                    findings.append(AuditFinding("QUANTITY_DRIFT", "error", f"items.{sku}.qty", m_qty, u_qty, f"Quantity drift on SKU '{sku}'."))
                if u_price != m_price:
                    findings.append(AuditFinding("UNIT_PRICE_DRIFT", "error", f"items.{sku}.unitPriceCents", m_price, u_price, f"Unit price drift on SKU '{sku}'."))

        for money_field, code in (
            ("taxCents", "TAX_DRIFT"),
            ("shippingCents", "SHIPPING_DRIFT"),
            ("discountCents", "DISCOUNT_DRIFT"),
            ("totalCents", "TOTAL_DRIFT"),
        ):
            u_val = _require_int(ucp_cart, money_field)
            m_val = _require_int(cart_mandate, money_field)
            if u_val != m_val:
                findings.append(AuditFinding(code, "error", money_field, m_val, u_val, f"{money_field} drifted between UCP cart and AP2 Cart Mandate."))

        ucp_subtotal = sum(q * p for q, p in ucp_items.values())
        expected_ucp_total = ucp_subtotal + _require_int(ucp_cart, "taxCents") + _require_int(ucp_cart, "shippingCents") - _require_int(ucp_cart, "discountCents")
        if _require_int(ucp_cart, "totalCents") != expected_ucp_total:
            findings.append(AuditFinding("CART_ARITHMETIC_MISMATCH", "error", "ucp_cart.totalCents", expected_ucp_total, ucp_cart["totalCents"], "UCP cart totalCents does not match arithmetic sum of lines + tax + shipping - discount."))

        max_pay = _require_int(payment_mandate, "maxAmountCents")
        if _require_int(ucp_cart, "totalCents") > max_pay:
            findings.append(AuditFinding("PAYMENT_CAP_EXCEEDED", "error", "payment_mandate.maxAmountCents", f">= {ucp_cart['totalCents']}", max_pay, "UCP totalCents exceeds AP2 Payment Mandate maxAmountCents."))

        approved = len(findings) == 0
        receipt_hash = hashlib.sha256(
            _canonical_json_bytes(
                {
                    "sessionId": session_id,
                    "cartMandateId": cm_id,
                    "paymentMandateId": pm_id,
                    "approved": approved,
                    "ucpTotalCents": ucp_cart.get("totalCents"),
                    "findingCodes": [f.code for f in findings],
                }
            )
        ).hexdigest()

        return AuditVerdict(
            approved=approved,
            status="PASS" if approved else "FAIL",
            session_id=session_id,
            cart_mandate_id=cm_id,
            payment_mandate_id=pm_id,
            receipt_hash=f"sha256:{receipt_hash}",
            findings=tuple(findings),
        )
