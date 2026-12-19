"""
Luminia Cloud Commercial Configuration & Tier Registry
======================================================
Defines the official commercial AETHOS - NOVA model tiers, credit top-up packs,
subscription tiers, and configuration management for the Luminia Cloud Public CLI.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

logger = logging.getLogger("luminia_cloud.config")

# Default filesystem paths
DEFAULT_CONFIG_DIR = Path.home() / ".luminia"
DEFAULT_CONFIG_PATH = Path(os.environ.get("LUMINIA_CONFIG_PATH") or (DEFAULT_CONFIG_DIR / "config.json"))

# Production endpoints & portal
DEFAULT_BASE_URL = "https://api.luminiaproductions.com"
PORTAL_URL = "https://platform.luminiaproductions.com/portal.html"

# Billing and credit labels
FREE_PREVIEW_CREDIT_LABEL = "Free Preview Credit"
PREVIEW_CREDITS_LABEL = "300 Preview Credits"


# =====================================================================
# Commercial Model Tiers (AETHOS - NOVA)
# =====================================================================
@dataclass
class CommercialModel:
    id: str
    name: str
    color: str
    icon: str
    description: str
    input_price_1m: float
    output_price_1m: float

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Model Tier Definitions
MODEL_LOW = CommercialModel(
    id="aethos-nova-low",
    name="AETHOS - NOVA (Low)",
    color="#10b981",
    icon="◈",
    description="High-Velocity Tactical Sentinel & Instant Recon",
    input_price_1m=0.50,
    output_price_1m=1.50,
)

MODEL_NORMAL = CommercialModel(
    id="aethos-nova",
    name="AETHOS - NOVA (Normal)",
    color="#3b82f6",
    icon="🛡️",
    description="AETHOS - NOVA · Flagship Dual-Core Autonomous Reasoning & Engineering Engine",
    input_price_1m=2.50,
    output_price_1m=10.00,
)

MODEL_HIGH = CommercialModel(
    id="aethos-nova-high",
    name="AETHOS - NOVA (High)",
    color="#f59e0b",
    icon="👑",
    description="Deep Multi-Vector Reasoning & Red-Team Synthesis",
    input_price_1m=8.00,
    output_price_1m=28.00,
)

MODEL_NOVA = MODEL_NORMAL

MODEL_15_PRO = CommercialModel(
    id="aethos-1.5-pro",
    name="AETHOS 1.5 Pro",
    color="#8b5cf6",
    icon="🧠",
    description="Complex Multi-Modal Reasoning & Advanced Software Engineering",
    input_price_1m=3.50,
    output_price_1m=10.50,
)

MODEL_15_DEEPTHINK = CommercialModel(
    id="aethos-1.5-deepthink",
    name="AETHOS 1.5 DeepThink",
    color="#ec4899",
    icon="🔮",
    description="Autonomous Deep Recursive Reasoning & Formal Verification",
    input_price_1m=4.50,
    output_price_1m=16.00,
)

MODEL_15_FLASH = CommercialModel(
    id="aethos-1.5-flash",
    name="AETHOS 1.5 Flash",
    color="#06b6d4",
    icon="◈",
    description="Ultra-Low Latency High-Throughput Stream Reasoning",
    input_price_1m=0.35,
    output_price_1m=1.05,
)

MODEL_PALAMEDES_V1 = CommercialModel(
    id="aethos-palamedes",
    name="AETHOS - PALAMEDES",
    color="#26B5A8",
    icon="◈",
    description="AETHOS - PALAMEDES · Full 4-Organ Bicameral 1-Brain (35B-A3B Shogun + 27B Forge + 9B Judge + 4B Scribe + Endocrine Hypothalamus)",
    input_price_1m=1.50,
    output_price_1m=6.00,
)

MODEL_CERBERUS = CommercialModel(
    id="aethos-cerberus",
    name="AETHOS - CERBERUS",
    color="#f59e0b",
    icon="🐺",
    description="AETHOS - CERBERUS · 3-Headed Small-Node Sovereign Engine (2x Judge-9B + 1x Scribe-4B + Endocrine Hypothalamus)",
    input_price_1m=0.40,
    output_price_1m=1.20,
)

MODEL_PALAMEDES_SYNERGIE = MODEL_PALAMEDES_V1
MODEL_PALAMEDES_CERBERUS = MODEL_CERBERUS
MODEL_SYMBIOSIS_V2 = MODEL_PALAMEDES_V1

MODEL_FORGE_V5 = CommercialModel(
    id="aethos-palamedes-forge-27b-v1",
    name="AETHOS-PALAMEDES Forge-27B v1",
    color="#f59e0b",
    icon="◈",
    description="Specialist Dense 16-Bit Code-Synthesis, Red-Team & Deep Vulnerability Engine",
    input_price_1m=2.00,
    output_price_1m=8.00,
)

MODEL_APEX = CommercialModel(
    id="aethos-daisanome",
    name="AETHOS Apex Sovereign",
    color="#10b981",
    icon="👑",
    description="Sovereign Multimodal & Offensive Security Cluster (Node 4)",
    input_price_1m=0.00,
    output_price_1m=0.00,
)

# Canonical models dictionary
CANONICAL_MODELS: dict[str, CommercialModel] = {
    "aethos-palamedes": MODEL_PALAMEDES_V1,
    "aethos-palamedes-v1": MODEL_PALAMEDES_V1,
    "aethos-cerberus": MODEL_CERBERUS,
    "aethos-palamedes-synergie": MODEL_PALAMEDES_V1,
    "aethos-palamedes-cerberus": MODEL_CERBERUS,
    "aethos-nova-low": MODEL_LOW,
    "aethos-nova": MODEL_NORMAL,
    "aethos-nova-high": MODEL_HIGH,
    "aethos-1.5-pro": MODEL_15_PRO,
    "aethos-1.5-deepthink": MODEL_15_DEEPTHINK,
    "aethos-1.5-flash": MODEL_15_FLASH,
    "aethos-symbiosis-v2": MODEL_PALAMEDES_V1,
    "aethos-palamedes-forge-27b-v1": MODEL_FORGE_V5,
    "aethos-forge-27b-v5": MODEL_FORGE_V5,
    "aethos-daisanome": MODEL_APEX,
}

# Alias resolution mapping
MODEL_ALIASES: dict[str, str] = {
    "palamedes": "aethos-palamedes",
    "aethos-palamedes": "aethos-palamedes",
    "palamedes-v1": "aethos-palamedes",
    "aethos-palamedes-v1": "aethos-palamedes",
    "synergie": "aethos-palamedes",
    "aethos-palamedes-synergie": "aethos-palamedes",
    "cerberus": "aethos-cerberus",
    "aethos-cerberus": "aethos-cerberus",
    "aethos-palamedes-cerberus": "aethos-cerberus",
    "low": "aethos-nova-low",
    "aethos-nova-low": "aethos-nova-low",
    "normal": "aethos-nova",
    "nova": "aethos-nova",
    "aethos-nova": "aethos-nova",
    "high": "aethos-nova-high",
    "aethos-nova-high": "aethos-nova-high",
    "pro": "aethos-1.5-pro",
    "1.5-pro": "aethos-1.5-pro",
    "aethos-1.5-pro": "aethos-1.5-pro",
    "deepthink": "aethos-1.5-deepthink",
    "1.5-deepthink": "aethos-1.5-deepthink",
    "aethos-1.5-deepthink": "aethos-1.5-deepthink",
    "flash": "aethos-1.5-flash",
    "1.5-flash": "aethos-1.5-flash",
    "aethos-1.5-flash": "aethos-1.5-flash",
    "symbiosis": "aethos-palamedes-v1",
    "symbiosis-v2": "aethos-palamedes-v1",
    "aethos-symbiosis-v2": "aethos-palamedes-v1",
    "forge": "aethos-palamedes-forge-27b-v1",
    "forge-v5": "aethos-palamedes-forge-27b-v1",
    "aethos-forge-27b-v5": "aethos-palamedes-forge-27b-v1",
    "aethos-palamedes-forge-27b-v1": "aethos-palamedes-forge-27b-v1",
    "raijin": "aethos-palamedes-v1",
    "apex": "aethos-daisanome",
    "aethos-apex": "aethos-daisanome",
    "daisanome": "aethos-daisanome",
    "aethos-daisanome": "aethos-daisanome",
}

DEFAULT_MODEL_ID = "aethos-palamedes-v1"

# Commercial models dictionary accessible by canonical ID and alias
COMMERCIAL_MODELS: dict[str, CommercialModel] = {
    "aethos-palamedes": MODEL_PALAMEDES_V1,
    "aethos-cerberus": MODEL_CERBERUS,
    "aethos-palamedes-v1": MODEL_PALAMEDES_V1,
    "aethos-palamedes-synergie": MODEL_PALAMEDES_V1,
    "aethos-palamedes-cerberus": MODEL_CERBERUS,
    "synergie": MODEL_PALAMEDES_V1,
    "cerberus": MODEL_CERBERUS,
    "palamedes": MODEL_PALAMEDES_V1,
    "palamedes-v1": MODEL_PALAMEDES_V1,
    "aethos-nova-low": MODEL_LOW,
    "low": MODEL_LOW,
    "aethos-nova": MODEL_NORMAL,
    "normal": MODEL_NORMAL,
    "nova": MODEL_NORMAL,
    "aethos-nova-high": MODEL_HIGH,
    "high": MODEL_HIGH,
    "aethos-1.5-pro": MODEL_15_PRO,
    "pro": MODEL_15_PRO,
    "1.5-pro": MODEL_15_PRO,
    "aethos-1.5-deepthink": MODEL_15_DEEPTHINK,
    "deepthink": MODEL_15_DEEPTHINK,
    "1.5-deepthink": MODEL_15_DEEPTHINK,
    "aethos-1.5-flash": MODEL_15_FLASH,
    "flash": MODEL_15_FLASH,
    "1.5-flash": MODEL_15_FLASH,
    "aethos-symbiosis-v2": MODEL_PALAMEDES_V1,
    "symbiosis": MODEL_PALAMEDES_V1,
    "aethos-palamedes-forge-27b-v1": MODEL_FORGE_V5,
    "aethos-forge-27b-v5": MODEL_FORGE_V5,
    "forge": MODEL_FORGE_V5,
}


def resolve_model_id(name_or_alias: Optional[str] = None) -> str:
    """Resolve an alias or model identifier to its canonical AETHOS - NOVA model ID."""
    if not name_or_alias:
        return DEFAULT_MODEL_ID
    cleaned = name_or_alias.strip().lower()
    if cleaned.startswith("/"):
        cleaned = cleaned[1:]
    return MODEL_ALIASES.get(cleaned, cleaned)


def get_model(name_or_alias: Optional[str] = None) -> CommercialModel:
    """Retrieve the CommercialModel specification for a model ID or alias."""
    model_id = resolve_model_id(name_or_alias)
    return CANONICAL_MODELS.get(model_id, MODEL_NORMAL)


# =====================================================================
# Credit Packs & Subscription Tiers
# =====================================================================
@dataclass
class CreditPack:
    id: str
    name: str
    price_eur: float
    credit_eur: float
    bonus_eur: float = 0.0
    description: str = ""

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SubscriptionTier:
    id: str
    name: str
    price_eur: float
    interval: str = "month"
    period: str = "/mo"
    description: str = ""

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Credit Packs Matching the Gateway
CREDIT_PACKS: dict[str, CreditPack] = {
    "topup_10": CreditPack(
        id="topup_10",
        name="Credit Pack 10",
        price_eur=10.00,
        credit_eur=10.00,
        bonus_eur=0.00,
        description="€10 Commercial API Credit",
    ),
    "topup_25": CreditPack(
        id="topup_25",
        name="Credit Pack 25",
        price_eur=25.00,
        credit_eur=25.00,
        bonus_eur=0.00,
        description="€25 Commercial API Credit",
    ),
    "topup_50": CreditPack(
        id="topup_50",
        name="Credit Pack 50",
        price_eur=50.00,
        credit_eur=55.00,
        bonus_eur=5.00,
        description="€50 Commercial API Credit + €5 bonus (€55 total credit)",
    ),
    "topup_100": CreditPack(
        id="topup_100",
        name="Credit Pack 100",
        price_eur=100.00,
        credit_eur=115.00,
        bonus_eur=15.00,
        description="€100 Commercial API Credit + €15 bonus (€115 total credit)",
    ),
    "topup_250": CreditPack(
        id="topup_250",
        name="Credit Pack €250",
        price_eur=250.00,
        credit_eur=300.00,
        bonus_eur=50.00,
        description="€250 Commercial API Credit + €50 bonus",
    ),
}

# Subscription Tiers Matching the Gateway
SUBSCRIPTION_TIERS: dict[str, SubscriptionTier] = {
    "developer": SubscriptionTier(
        id="developer",
        name="Developer",
        price_eur=49.00,
        interval="month",
        period="/mo",
        description="Developer tier: €49/mo priority access & standard rate limits",
    ),
    "sovereign_node": SubscriptionTier(
        id="sovereign_node",
        name="Sovereign Node",
        price_eur=299.00,
        interval="month",
        period="/mo",
        description="Sovereign Node tier: €299/mo high-throughput compute & extended context",
    ),
    "enterprise_enclave": SubscriptionTier(
        id="enterprise_enclave",
        name="Enterprise Enclave",
        price_eur=1499.00,
        interval="month",
        period="/mo",
        description="Enterprise Enclave tier: €1499/mo isolated deployment & custom SLA",
    ),
}


# =====================================================================
# Commercial Configuration Manager
# =====================================================================
class CommercialConfig:
    """
    Manages persistent configuration for Luminia Cloud Public CLI.
    Persists configuration in ~/.luminia/config.json.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        session_token: Optional[str] = None,
        email: Optional[str] = None,
        default_model: str = "aethos-nova",
        base_url: Optional[str] = None,
        tools_enabled: bool = True,
        config_path: Optional[Union[Path, str]] = None,
    ):
        self.config_path = (
            Path(config_path).expanduser().resolve()
            if config_path
            else DEFAULT_CONFIG_PATH
        )
        explicit_base_url = base_url.strip() if isinstance(base_url, str) and base_url.strip() else None
        self.api_key: Optional[str] = api_key
        self.session_token: Optional[str] = session_token
        self.email: Optional[str] = email
        self.default_model: str = default_model
        self.base_url: str = explicit_base_url or "https://api.luminiaproductions.com"
        self.tools_enabled: bool = tools_enabled

        # Auto-load if config file exists and credentials weren't explicitly supplied
        if self.config_path.is_file() and api_key is None and session_token is None and email is None:
            self.load()
            if explicit_base_url:
                self.base_url = explicit_base_url
        elif not self.config_path.is_file() and api_key is None and session_token is None and email is None:
            legacy_cred = self.config_path.parent / "credentials.json"
            if legacy_cred.is_file():
                try:
                    with open(legacy_cred, "r", encoding="utf-8") as f:
                        cdata = json.load(f)
                        if isinstance(cdata, dict):
                            self.api_key = cdata.get("api_key")
                            self.email = cdata.get("account_email") or cdata.get("email")
                except Exception:
                    pass

        # Environment variable overrides (explicit constructor base_url always takes precedence)
        env_key = os.environ.get("LUMINIA_API_KEY")
        if env_key and not self.api_key:
            self.api_key = env_key

        env_url = os.environ.get("LUMINIA_API_URL") or os.environ.get("LUMINIA_BASE_URL")
        if env_url and not explicit_base_url:
            self.base_url = env_url

    def load(self, path: Optional[Union[Path, str]] = None) -> "CommercialConfig":
        """Load configuration from disk."""
        target_path = Path(path).expanduser().resolve() if path else self.config_path
        if not target_path.is_file():
            return self

        try:
            with open(target_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            if isinstance(data, dict):
                if "api_key" in data:
                    self.api_key = data.get("api_key")
                if "session_token" in data:
                    self.session_token = data.get("session_token")
                if "email" in data:
                    self.email = data.get("email")
                if "default_model" in data and data["default_model"]:
                    self.default_model = str(data["default_model"])
                if "base_url" in data and data["base_url"]:
                    self.base_url = str(data["base_url"])
                if "tools_enabled" in data and data["tools_enabled"] is not None:
                    self.tools_enabled = bool(data["tools_enabled"])
        except Exception as e:
            logger.warning(f"Error loading configuration from {target_path}: {e}")

        return self

    def save(self, path: Optional[Union[Path, str]] = None) -> None:
        """Write configuration to disk."""
        target_path = Path(path).expanduser().resolve() if path else self.config_path
        target_path.parent.mkdir(parents=True, exist_ok=True)

        payload = self.to_dict()
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

        try:
            target_path.chmod(0o600)
        except Exception:
            pass

    def to_dict(self) -> dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "api_key": self.api_key,
            "session_token": self.session_token,
            "email": self.email,
            "default_model": self.default_model,
            "base_url": self.base_url,
            "tools_enabled": self.tools_enabled,
        }

    def update(self, auto_save: bool = False, **kwargs: Any) -> "CommercialConfig":
        """Update configuration fields."""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
        if auto_save:
            self.save()
        return self

    @property
    def is_authenticated(self) -> bool:
        """Return True if credentials are configured."""
        return bool(self.api_key or self.session_token)

    @property
    def auth_headers(self) -> dict[str, str]:
        """Return authorization headers based on active credentials."""
        if self.api_key:
            return {"Authorization": f"Bearer {self.api_key}"}
        if self.session_token:
            return {"Authorization": f"Bearer {self.session_token}"}
        return {}

    def clear(self, save: bool = True) -> None:
        """Clear user authentication details."""
        self.api_key = None
        self.session_token = None
        self.email = None
        if save:
            self.save()

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def __setitem__(self, key: str, value: Any) -> None:
        setattr(self, key, value)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def __repr__(self) -> str:
        masked_key = (
            f"{self.api_key[:6]}...{self.api_key[-4:]}"
            if self.api_key and len(self.api_key) > 10
            else ("<set>" if self.api_key else "<none>")
        )
        return (
            f"CommercialConfig(email={self.email!r}, "
            f"api_key={masked_key!r}, "
            f"default_model={self.default_model!r}, "
            f"base_url={self.base_url!r}, "
            f"tools_enabled={self.tools_enabled})"
        )
