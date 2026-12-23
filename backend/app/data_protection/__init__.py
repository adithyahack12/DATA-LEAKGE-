"""SentinelDLP Layer 1 — Self-Protecting & Active Data Protection Engine package."""

from app.data_protection.access_control import ZeroTrustDecision, verify_zero_trust_access
from app.data_protection.access_revocation import (
    restore_file_access,
    revoke_file_access,
    update_file_policy,
)
from app.data_protection.app_access_control import (
    enforce_application_file_access,
    list_app_access_attempts,
    list_approved_applications,
    upsert_application_policy,
)
from app.data_protection.data_classifier import DataClassificationResult, classify_for_protection
from app.data_protection.file_encryption import (
    SPF_FORMAT_MAGIC,
    decrypt_spf_bytes,
    encrypt_to_spf_bytes,
    parse_spf_header,
    resolve_vault_path,
)
from app.data_protection.file_integrity import (
    baseline_protected_file_integrity,
    list_integrity_baselines,
    recover_trusted_version,
    simulate_tamper_on_demo_file,
    verify_file_integrity,
)
from app.data_protection.key_management import (
    build_key_aad,
    derive_master_kek,
    generate_dek,
    unwrap_dek,
    wrap_dek,
)
from app.data_protection.policy_engine import ProtectionPolicy, evaluate_static_policy
from app.data_protection.secure_viewer import (
    apply_dynamic_watermark,
    build_sandbox_view,
    detokenize_value,
    tokenize_sensitive_text,
    trace_watermark,
)
from app.data_protection.usb_write_guard import (
    detect_connected_usb_drives,
    enforce_usb_write_attempt,
    get_windows_usb_write_policy,
    list_usb_devices,
    list_usb_write_attempts,
    register_usb_device,
    set_usb_device_status,
    set_windows_usb_write_protect,
    sync_detected_usb_drives,
)

__all__ = [
    "DataClassificationResult",
    "ProtectionPolicy",
    "SPF_FORMAT_MAGIC",
    "ZeroTrustDecision",
    "apply_dynamic_watermark",
    "baseline_protected_file_integrity",
    "build_key_aad",
    "build_sandbox_view",
    "classify_for_protection",
    "decrypt_spf_bytes",
    "derive_master_kek",
    "detect_connected_usb_drives",
    "detokenize_value",
    "encrypt_to_spf_bytes",
    "enforce_application_file_access",
    "enforce_usb_write_attempt",
    "evaluate_static_policy",
    "generate_dek",
    "get_windows_usb_write_policy",
    "list_app_access_attempts",
    "list_approved_applications",
    "list_integrity_baselines",
    "list_usb_devices",
    "list_usb_write_attempts",
    "parse_spf_header",
    "recover_trusted_version",
    "register_usb_device",
    "resolve_vault_path",
    "restore_file_access",
    "revoke_file_access",
    "set_usb_device_status",
    "set_windows_usb_write_protect",
    "simulate_tamper_on_demo_file",
    "sync_detected_usb_drives",
    "tokenize_sensitive_text",
    "trace_watermark",
    "unwrap_dek",
    "update_file_policy",
    "upsert_application_policy",
    "verify_file_integrity",
    "verify_zero_trust_access",
    "wrap_dek",
]

