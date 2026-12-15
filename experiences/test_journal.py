"""Tests isolés du journal avec Python 3.12, sans Docker ni données du jury."""

import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "HK2026_PHASE2_hallucination"))
from dashboard.admin import app


class TestJournal(unittest.TestCase):
    def setUp(self):
        dossier = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(dossier) / "decisions.jsonl"
        self.enterContext(patch.object(app, "DECISIONS", self.path))

    def ajouter(self, i):
        app.enregistrer(dict(event_id="D1", decision="accepter", motif=str(i), auteur="Test"))

    def test_concurrence(self):
        self.assertEqual(app.decisions(), [])
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(self.ajouter, range(12)))
        self.assertEqual(len(app.decisions()), 12)

    def test_ligne_invalide(self):
        self.ajouter(1)
        debut = self.path.read_bytes()
        for ligne in (b'{"motif":', b"\xff\n", b"[]\n", b"\n", b"{}\n", debut):
            with self.subTest(ligne=ligne):
                self.path.write_bytes(debut + ligne)
                with self.assertRaisesRegex(app.JournalInvalide, "ligne 2"):
                    self.ajouter(2)
                self.assertEqual(self.path.read_bytes(), debut + ligne)

    def test_modification_et_troncature(self):
        self.ajouter(1)
        original = self.path.read_bytes()
        for contenu in (original.replace(b"Test", b"test"), original.rstrip()):
            self.path.write_bytes(contenu)
            with self.assertRaisesRegex(app.JournalInvalide, "ligne 1"):
                app.decisions()


if __name__ == "__main__":
    unittest.main()
