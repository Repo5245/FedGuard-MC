import torch

from fedguard.fl import CATA


def _round(rng, honest_dir, n_mal, cloud_sizes=(5, 5, 5)):
    U, cid = [], 0
    for k, n in enumerate(cloud_sizes):
        for i in range(n):
            mal = i < n_mal and k == 0
            v = honest_dir + 0.05 * torch.randn(len(honest_dir), generator=rng)
            if mal:
                v = -5.0 * v                                   # sign-flip attack
            U.append(dict(vec=v, n=100, cloud=f"cloud{k}", cid=cid, malicious=mal))
            cid += 1
    return U


def test_cata_keeps_direction_and_distrusts_sign_flippers():
    rng = torch.Generator().manual_seed(0)
    honest = torch.ones(50)
    agg = CATA()
    for _ in range(5):
        U = _round(rng, honest, n_mal=2)
        delta, info = agg(U)
    assert torch.nn.functional.cosine_similarity(delta, honest, dim=0) > 0.95
    mal = [u["cid"] for u in U if u["malicious"]]
    good = [u["cid"] for u in U if not u["malicious"]]
    assert max(info["reputation"][c] for c in mal) < 0.3      # excluded
    assert min(info["reputation"][c] for c in good) > agg.drop    # every honest client still counted


def test_cata_without_attack_equals_honest_average():
    rng = torch.Generator().manual_seed(1)
    U = _round(rng, torch.ones(20), n_mal=0)
    delta, _ = CATA()(U)
    mean = torch.stack([u["vec"] for u in U]).mean(0)
    assert torch.allclose(delta, mean, atol=0.05)


def test_cata_two_clients_per_cloud_keeps_honest_and_drops_sign_flip():
    rng = torch.Generator().manual_seed(2)
    honest = torch.ones(30)
    agg = CATA()
    for _ in range(5):
        U = []
        for k in range(3):
            for i in range(2):
                v = honest + 0.05 * torch.randn(30, generator=rng)
                mal = (k == 0 and i == 0)
                U.append(dict(vec=-5 * v if mal else v, n=100, cloud=f"c{k}", cid=f"{k}-{i}", malicious=mal))
        delta, info = agg(U)
    assert info["reputation"]["0-0"] < agg.drop
    assert min(v for c, v in info["reputation"].items() if c != "0-0") > 0.99
    assert torch.nn.functional.cosine_similarity(delta, honest, dim=0) > 0.95
