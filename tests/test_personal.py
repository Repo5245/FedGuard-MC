import copy

import torch

from fedguard.experiment import personalise
from fedguard.fl import Client
from fedguard.model import FedGuardNet, shared_state

from test_model import _window


def _labelled(seed):
    w = _window()
    w["y"] = torch.randint(0, 3, (40,), generator=torch.Generator().manual_seed(seed))
    return w


def test_private_head_is_not_shared():
    m = FedGuardNet(30, {"cloudA": 7}, private_head=True)
    assert not any(m.is_shared(k) for k in m.state_dict() if k.startswith("head."))
    assert all(m.is_shared(k) for k in m.state_dict() if k.startswith(("canon.", "g1.", "g2.")))


def test_personalise_never_does_worse_on_own_validation():
    torch.manual_seed(0)
    m = FedGuardNet(30, {"cloudA": 7})
    c = Client(0, "cloudA", [_labelled(i) for i in range(4)], [_labelled(10)], [_labelled(20)])
    g = shared_state(m)
    c.private = {k: v.clone() for k, v in m.state_dict().items() if not m.is_shared(k)}
    from fedguard.experiment import _val_macro_f1
    m.load_state_dict({**m.state_dict(), **g, **c.private})
    before = _val_macro_f1(m, c)
    personalise(m, g, [c], {"lr": 0.01, "finetune_epochs": 3})
    m.load_state_dict({**m.state_dict(), **g, **c.private})
    assert _val_macro_f1(m, c) >= before
    assert set(c.private) == set(m.state_dict())     # the whole fine-tuned model stays with the client
