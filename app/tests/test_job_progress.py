import unittest

from footprint.config import ScanConfig
from footprint.engine.scan import STEP_DONE
from footprint.pipeline import StepTracker, plan_steps


def make(modules, email=False):
    job = {}
    cfg = ScanConfig(targets=["a.pt", "b.pt"], modules=modules)
    return job, StepTracker(job, cfg, email)


class JobProgressTest(unittest.TestCase):
    def test_plan_includes_http_and_whois_for_competitive(self):
        cfg = ScanConfig(targets=["a.pt"], modules=["dns", "competitiva", "ports"])
        assert plan_steps(cfg) == ["http", "dns", "whois", "competitiva"]   # ports desligado por omissão


    def test_percent_moves_with_steps_and_targets(self):
        job, t = make(["dns", "crawler"], email=True)
        assert job["percent"] == 0 and list(job["final_steps"]) == ["relatorio", "e-mail"]
        t.update("a.pt", "crawler: nível 1, 28 páginas")
        assert job["steps"]["a.pt"]["crawler"] == "a correr"
        first = job["percent"]
        t.update("a.pt", f"crawler: {STEP_DONE}")
        assert job["steps"]["a.pt"]["crawler"] == "concluído" and job["percent"] > first
        t.update("a.pt", STEP_DONE)                     # alvo terminado fecha as etapas que faltavam
        assert set(job["steps"]["a.pt"].values()) == {"concluído"}
        assert set(job["steps"]["b.pt"].values()) == {"pendente"}
        t.update("relatorio", "a gerar")
        assert set(job["steps"]["b.pt"].values()) == {"concluído"}
        assert job["final_steps"] == {"relatorio": "a correr", "e-mail": "pendente"}
        assert job["percent"] < 100
        t.finish()
        assert job["percent"] == 100


    def test_unknown_messages_are_ignored(self):
        job, t = make(["dns"])
        t.update("a.pt", "tech: a sondar páginas de erro")
        t.update("zzz", "dns: em curso")
        assert job["percent"] == 0
