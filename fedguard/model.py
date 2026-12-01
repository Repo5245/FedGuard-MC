"""C1 per-cloud adapters + C2 time-windowed edge GNN (E-GraphSAGE style) with an
energy-based open-set (zero-day) score."""
from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F

from .schema import CLASSES


def _mean_agg(msg: torch.Tensor, index: torch.Tensor, n: int) -> torch.Tensor:
    out = torch.zeros(n, msg.size(1), dtype=msg.dtype, device=msg.device).index_add_(0, index, msg)
    cnt = torch.zeros(n, 1, dtype=msg.dtype, device=msg.device).index_add_(
        0, index, torch.ones(index.size(0), 1, dtype=msg.dtype, device=msg.device))
    return out / cnt.clamp(min=1)


class EdgeSAGELayer(nn.Module):
    """Node update from incident flows: h_v' = ReLU(W_s [h_v || mean_{(u,v)} W_m [e_uv || h_u]])."""

    def __init__(self, node_dim, edge_dim, out_dim):
        super().__init__()
        self.msg = nn.Linear(edge_dim + node_dim, out_dim)
        self.upd = nn.Linear(node_dim + out_dim, out_dim)

    def forward(self, h, e, ei, edge_w=None):
        src, dst = ei
        m_in = self.msg(torch.cat([e, h[src]], 1))      # message to dst from src
        m_out = self.msg(torch.cat([e, h[dst]], 1))     # message to src from dst
        if edge_w is not None:
            m_in, m_out = m_in * edge_w[:, None], m_out * edge_w[:, None]
        agg = _mean_agg(torch.cat([m_in, m_out]), torch.cat([dst, src]), h.size(0))
        return F.relu(self.upd(torch.cat([h, agg], 1)))


class FedGuardNet(nn.Module):
    """
    schema_mode:
      'adapter'   (ours, C1)  canonical encoder is federated, native adapter stays local per cloud
      'canonical'             only the canonical block is used (native features discarded)
      'union'                 classic zero-padded union schema, everything federated
    arch: 'gnn' (ours, C2) or 'mlp' (per-flow classifier as in most FL-IDS papers)
    """

    def __init__(self, canon_dim: int, native_dims: dict, hidden=64, arch="gnn", schema_mode="adapter",
                 n_classes=len(CLASSES), dropout=0.1, private_head=False):
        super().__init__()
        self.arch, self.schema_mode, self.private_head = arch, schema_mode, private_head
        self.canon = nn.Linear(canon_dim, hidden)
        self.adapters = nn.ModuleDict({c: nn.Sequential(nn.Linear(d, hidden), nn.ReLU(), nn.Linear(hidden, hidden))
                                       for c, d in native_dims.items()})
        self.norm = nn.LayerNorm(hidden)
        self.drop = nn.Dropout(dropout)
        if arch == "gnn":
            self.g1 = EdgeSAGELayer(3, hidden, hidden)
            self.g2 = EdgeSAGELayer(hidden, hidden, hidden)
            head_in = 3 * hidden
        else:
            self.mlp = nn.Sequential(nn.Linear(hidden, hidden), nn.ReLU())
            head_in = hidden
        self.head = nn.Sequential(nn.Linear(head_in, hidden), nn.ReLU(), nn.Dropout(dropout),
                                  nn.Linear(hidden, n_classes))

    # ---- which parameters are federated (shared) vs kept private ---------- #
    def is_shared(self, name: str) -> bool:
        if name.startswith("adapters."):
            return self.schema_mode == "union"
        if name.startswith("head.") and self.private_head:   # FedPer-style personalisation: head stays local
            return False
        return True

    def edge_embed(self, xc, xn, cloud):
        z = self.canon(xc)
        if self.schema_mode in ("adapter", "union"):
            z = z + self.adapters[cloud](xn)
        return self.drop(F.relu(self.norm(z)))

    def forward(self, w: dict, cloud: str, edge_w=None, return_emb=False, xc=None, xn=None):
        e = self.edge_embed(w["xc"] if xc is None else xc, w["xn"] if xn is None else xn, cloud)
        if self.arch == "gnn":
            ei = w["edge_index"]
            h = self.g1(w["node_x"], e, ei, edge_w)
            h = self.g2(h, e, ei, edge_w)
            z = torch.cat([h[ei[0]], h[ei[1]], e], 1)
        else:
            z = self.mlp(e)
        logits = self.head(z)
        return (logits, z) if return_emb else logits


def energy(logits: torch.Tensor) -> torch.Tensor:
    """Free energy E(x) = -logsumexp(f(x)); higher = less familiar (Liu et al., NeurIPS 2020)."""
    return -torch.logsumexp(logits, dim=1)


def shared_state(model: FedGuardNet) -> dict:
    return {k: v.detach().clone() for k, v in model.state_dict().items() if model.is_shared(k)}


def flat(sd: dict) -> torch.Tensor:
    return torch.cat([v.flatten().float() for v in sd.values()])


def unflat(vec: torch.Tensor, like: dict) -> dict:
    out, i = {}, 0
    for k, v in like.items():
        n = v.numel()
        out[k] = vec[i:i + n].view_as(v).to(v.dtype)
        i += n
    return out
