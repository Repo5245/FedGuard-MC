import torch

from fedguard.model import FedGuardNet, energy


def _window(n_flows=40, n_nodes=10, cdim=30, ndim=7):
    g = torch.Generator().manual_seed(0)
    return dict(xc=torch.randn(n_flows, cdim, generator=g), xn=torch.randn(n_flows, ndim, generator=g),
                edge_index=torch.randint(0, n_nodes, (2, n_flows), generator=g),
                node_x=torch.ones(n_nodes, 3), y=torch.zeros(n_flows, dtype=torch.long))


def test_forward_shapes_for_gnn_and_mlp():
    for arch in ("gnn", "mlp"):
        m = FedGuardNet(30, {"cloudA": 7}, arch=arch)
        lg = m(_window(), "cloudA")
        assert lg.shape == (40, 7)
        assert energy(lg).shape == (40,)


def test_adapters_stay_private_only_in_adapter_mode():
    m = FedGuardNet(30, {"cloudA": 7, "cloudB": 5}, schema_mode="adapter")
    assert not any(m.is_shared(k) for k in m.state_dict() if k.startswith("adapters."))
    assert any(m.is_shared(k) for k in m.state_dict() if k.startswith("head."))
    u = FedGuardNet(30, {"cloudA": 7, "cloudB": 5}, schema_mode="union")
    assert all(u.is_shared(k) for k in u.state_dict())
