"""C4 - Explainable alerts.

* Feature attribution: Integrated Gradients (Sundararajan et al., ICML 2017) on the flow's canonical
  and native features, so the analyst sees *which* traffic properties caused the alert.
* Structural attribution: gradient saliency w.r.t. a soft mask on every flow in the window graph -
  the top-k flows are the neighbouring connections (e.g. the same scanner hitting many hosts)
  that the GNN relied on. This is a lightweight GNNExplainer-style explanation.
"""
from __future__ import annotations

import torch

from .schema import CLASSES


def integrated_gradients(model, w, cloud, edge_id: int, target: int, steps: int = 32):
    model.eval()
    xc0, xn0 = w["xc"], w["xn"]
    total_c, total_n = torch.zeros_like(xc0[edge_id]), torch.zeros_like(xn0[edge_id])
    for a in torch.linspace(1 / steps, 1, steps):
        xc, xn = xc0.clone(), xn0.clone()
        xc[edge_id] = xc0[edge_id] * a
        xn[edge_id] = xn0[edge_id] * a
        xc.requires_grad_(True), xn.requires_grad_(True)
        out = model(w, cloud, xc=xc, xn=xn)[edge_id, target]
        gc, gn = torch.autograd.grad(out, [xc, xn])
        total_c += gc[edge_id]
        total_n += gn[edge_id]
    return (xc0[edge_id] * total_c / steps).detach(), (xn0[edge_id] * total_n / steps).detach()


def edge_saliency(model, w, cloud, edge_id: int, target: int):
    if model.arch != "gnn":
        return torch.zeros(len(w["y"]))
    mask = torch.ones(len(w["y"]), requires_grad=True)
    out = model(w, cloud, edge_w=mask)[edge_id, target]
    (g,) = torch.autograd.grad(out, [mask])
    return g.detach()


def explain_alert(model, w, cloud, edge_id, canon_names, native_names, top_k=8):
    with torch.no_grad():
        p = model(w, cloud)[edge_id].softmax(0)
    target = int(p.argmax())
    ac, an = integrated_gradients(model, w, cloud, edge_id, target)
    feats = [(canon_names[i], float(ac[i])) for i in range(len(ac))] + \
            [(f"[{cloud}] " + native_names[i], float(an[i])) for i in range(len(an))]
    feats.sort(key=lambda t: -abs(t[1]))
    sal = edge_saliency(model, w, cloud, edge_id, target)
    sal[edge_id] = 0
    top_edges = sal.abs().argsort(descending=True)[:top_k].tolist()
    ei = w["edge_index"]
    return dict(predicted=CLASSES[target], confidence=float(p[target]), true=CLASSES[int(w["y"][edge_id])],
                top_features=feats[:top_k],
                related_flows=[dict(edge=int(j), src_node=int(ei[0, j]), dst_node=int(ei[1, j]),
                                    label=CLASSES[int(w["y"][j])], saliency=float(sal[j])) for j in top_edges],
                alert_edge=dict(src_node=int(ei[0, edge_id]), dst_node=int(ei[1, edge_id])))
