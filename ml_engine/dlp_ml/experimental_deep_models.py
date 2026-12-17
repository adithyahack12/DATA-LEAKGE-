"""Optional PyTorch GRU and DistilBERT reference models (corrected from blueprint)."""

from __future__ import annotations

try:
    import torch
    from torch import nn

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover - optional heavy dependency
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    TORCH_AVAILABLE = False


if TORCH_AVAILABLE:

    class BehaviorSequenceGRU(nn.Module):  # type: ignore[misc]
        """GRU sequence classifier returning raw logits for BCEWithLogitsLoss.

        Fixes the blueprint issue where a final Sigmoid was paired with BCEWithLogitsLoss;
        raw logits are returned during training/eval and sigmoid() is applied only for
        probability display at inference time.
        """

        def __init__(self, input_dim: int = 7, hidden_dim: int = 32) -> None:
            super().__init__()
            self.gru = nn.GRU(input_dim, hidden_dim, batch_first=True)
            self.head = nn.Linear(hidden_dim, 1)

        def forward(self, x: "torch.Tensor") -> "torch.Tensor":
            _, h_n = self.gru(x)
            return self.head(h_n.squeeze(0)).squeeze(-1)
