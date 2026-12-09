import unittest

from footprint.reports.good_practices import good_checks, summary_sentence
from footprint.reports.simplified import build_simple_blocks


def target(blocked: bool) -> dict:
    t = {"target": "exemplo.pt", "url": "https://exemplo.pt", "host": "exemplo.pt",
         "modules_run": ["http", "active"], "errors": {},
         "http": {"final_url": "https://exemplo.pt", "is_https": True, "headers": {}, "security_headers": []},
         "active": {"files": {"robots.txt": {"found": True, "status": 200}, "humans.txt": {"found": False, "status": 404}}},
         "summary": {"exposure_score": 10, "exposure_level": "baixa", "counts": {"alta": 0, "media": 0, "baixa": 0},
                     "findings": []}}
    if blocked:
        t["blocked"] = {"at": "15:53:21", "reason": "ConnectTimeout", "message": "..."}
    return t


class BlockReportTest(unittest.TestCase):
    def test_block_is_a_positive_check(self):
        checks = good_checks(target(True), probes=True)
        self.assertEqual(checks[0]["area"], "Proteção ativa")
        self.assertIn("15:53:21", " ".join(checks[0]["output"]))
        self.assertIn(".php", checks[0]["what"])                      # com sondas, diz o que as disparou
        self.assertNotIn(".php", good_checks(target(True))[0]["what"])
        self.assertFalse([c for c in good_checks(target(False)) if c["area"] == "Proteção ativa"])

    def test_counts_in_summary_and_simplified(self):
        result = {"targets": [target(True)], "config": {"attack_probes": True}}
        with_block = summary_sentence(result)
        without = summary_sentence({"targets": [target(False)], "config": {}})
        self.assertGreater(int(with_block.split()[0]), int(without.split()[0]))   # a proteção conta como verificação
        text = " ".join(b.get("text", "") for b in build_simple_blocks(result, {}) if isinstance(b.get("text"), str))
        self.assertIn("proteção ativa", text)
        self.assertIn("subestimado", text)


if __name__ == "__main__":
    unittest.main()
