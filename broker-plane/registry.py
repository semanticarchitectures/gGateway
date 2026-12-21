"""Lightweight Semantic Service Registry for gGateway Broker Plane.

Indexes cross-enclave data products with descriptions, tags, schemas,
sensitivity tiers, and supported derived metrics. Supports semantic keyword
scoring so Enclave B consumers can discover products on demand.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class DataProduct:
    product_id: str
    enclave: str
    title: str
    description: str
    tags: list[str]
    sensitivity: str
    source_endpoint: str
    allowed_fields: list[str]
    pii_fields: list[str]
    supported_derivations: list[str] = field(default_factory=list)
    requires_hitl_approval: bool = True


DEFAULT_PRODUCTS: list[DataProduct] = [
    DataProduct(
        product_id="customer_summary",
        enclave="enclave-a",
        title="Customer Order Summary",
        description="Regional customer order totals, settlement status, and customer account records (contains PII scrubbed at egress).",
        tags=["customer", "orders", "revenue", "region", "totals", "settlement", "analytics"],
        sensitivity="restricted_pii",
        source_endpoint="/api/v1/records",
        allowed_fields=["record_id", "region", "order_total", "status"],
        pii_fields=["ssn", "email", "phone", "credit_card", "account_number", "dob", "notes"],
        supported_derivations=["regional_order_totals", "status_counts"],
        requires_hitl_approval=True,
    ),
    DataProduct(
        product_id="order_metrics",
        enclave="enclave-a",
        title="Order Fulfillment Metrics",
        description="Aggregated order volume, revenue by region, and settlement latency KPIs for operations and finance.",
        tags=["orders", "metrics", "kpi", "revenue", "region", "operations", "finance"],
        sensitivity="internal",
        source_endpoint="/api/v1/records",
        allowed_fields=["record_id", "region", "order_total", "status"],
        pii_fields=["ssn", "email", "phone", "credit_card", "account_number", "dob"],
        supported_derivations=["regional_order_totals", "status_counts"],
        requires_hitl_approval=True,
    ),
    DataProduct(
        product_id="inventory_levels",
        enclave="enclave-a",
        title="Warehouse Inventory Levels",
        description="Regional stock availability, reorder thresholds, and warehouse capacity snapshots.",
        tags=["inventory", "warehouse", "stock", "supply-chain", "region", "operations"],
        sensitivity="internal",
        source_endpoint="/api/v1/records",
        allowed_fields=["record_id", "region", "status"],
        pii_fields=[],
        supported_derivations=["status_counts"],
        requires_hitl_approval=False,
    ),
]


def _tokenize(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-z0-9]+", text.lower()) if len(tok) >= 2}


class SemanticRegistry:
    def __init__(self, products: list[DataProduct] | None = None) -> None:
        self._products: dict[str, DataProduct] = {
            p.product_id: p for p in (products or DEFAULT_PRODUCTS)
        }

    def list_all(self) -> list[dict]:
        return [asdict(p) for p in self._products.values()]

    def get(self, product_id: str) -> DataProduct | None:
        return self._products.get(product_id)

    def discover(self, query: str, limit: int = 5) -> list[dict]:
        q_tokens = _tokenize(query)
        if not q_tokens:
            return self.list_all()[:limit]

        scored: list[tuple[float, DataProduct]] = []
        for prod in self._products.values():
            doc_tokens = (
                _tokenize(prod.product_id.replace("_", " "))
                | _tokenize(prod.title)
                | _tokenize(prod.description)
                | set(t.lower() for t in prod.tags)
                | _tokenize(" ".join(prod.supported_derivations).replace("_", " "))
            )
            overlap = q_tokens & doc_tokens
            if not overlap:
                continue
            tag_bonus = sum(1.5 for t in q_tokens if t in prod.tags)
            score = (len(overlap) + tag_bonus) / max(len(q_tokens), 1)
            scored.append((round(score, 4), prod))

        scored.sort(key=lambda item: (-item[0], item[1].product_id))
        return [
            {**asdict(prod), "relevance_score": score}
            for score, prod in scored[:limit]
        ]
