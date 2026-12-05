"""The isolated V3 runtime server answers an over-length input as WARN "inspection unavailable"."""
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "services/pretrained-v3/src"))
try:
    import runtime_server
except ImportError as error:  # generated protobuf modules not built in this checkout
    runtime_server = None
    SKIP = str(error)

from src.v3.limits import OVER_LENGTH_MESSAGE, InputTooLongError

MANIFEST = {"model_id": "privoke-v3-balanced", "blob": "b", "parameter_count": 1, "architecture": "a",
            "source": {"weights_sha256": "w"}, "vocab": "v"}


class Model:
    def __init__(self, error):
        self.error = error

    def findings(self, text, identity):
        raise self.error


def serve(error, hint="", model=None):
    server = object.__new__(runtime_server.RuntimeServer)
    server.lock = threading.Lock()
    server.cache = {"sha": (MANIFEST, model or Model(error))}
    request = runtime_server.runtime_pb2.AnalyzePromptRequest(
        text="x", layers=[4], semantic_model_id="privoke-v3-balanced", metadata={"v3_checkpoint": "sha"}, visibility_hint=hint)
    return server.AnalyzePrompt(request, None)


@unittest.skipIf(runtime_server is None, "generated protobuf modules unavailable")
class OverLengthServiceTests(unittest.TestCase):
    def test_over_length_is_warn_unavailable_not_block(self):
        response = serve(InputTooLongError(900))
        self.assertEqual((response.action, response.allowed, response.masked_text, response.error), ("WARN", True, "", ""))
        self.assertEqual(response.reason, "Inspection unavailable: semantic: " + OVER_LENGTH_MESSAGE)
        self.assertEqual(response.metadata["inspection_unavailable"], "semantic: " + OVER_LENGTH_MESSAGE)
        self.assertEqual([(l.layer, l.status, l.error) for l in response.layers], [(4, "unavailable", OVER_LENGTH_MESSAGE)])

    def test_hinted_visibility_reaches_the_clean_classification(self):
        self.assertEqual(serve(InputTooLongError(900), "P2").classification.visibility, "P2")
        self.assertEqual(serve(InputTooLongError(900)).classification.visibility, "PU")

    IDENTITY_KEYS = {"architecture", "artifact_checksum", "backbone_sha256", "model_id", "model_version",
                     "parameter_count", "parameter_fingerprint", "tokenizer_sha256"}  # golden row hint-unknown

    def test_invalid_hint_is_an_in_band_keyerror_block_with_identity_on_short_and_over_length_input(self):
        class Clean:
            def findings(self, text, identity):
                return []
        for model in (Model(InputTooLongError(900)), Clean()):
            response = serve(None, "p2", model)
            self.assertEqual((response.action, response.allowed), ("BLOCK", False))
            self.assertEqual(response.error, "KeyError: 'p2'")
            self.assertEqual(response.layers[0].status, "error")
            self.assertEqual({k.removeprefix("privoke.semantic.") for k in response.metadata}, self.IDENTITY_KEYS)
            self.assertTrue(all(k.startswith("privoke.semantic.") for k in response.metadata))

    def test_a_model_failure_wins_over_an_invalid_hint(self):
        response = serve(ValueError("boom"), "p2")
        self.assertEqual((response.action, response.error), ("BLOCK", "ValueError: boom"))
        self.assertEqual({k.removeprefix("privoke.semantic.") for k in response.metadata}, self.IDENTITY_KEYS)

    def test_over_length_warn_keeps_identity_metadata(self):
        response = serve(InputTooLongError(900))
        self.assertTrue(self.IDENTITY_KEYS <= {k.removeprefix("privoke.semantic.") for k in response.metadata})
        self.assertIn("inspection_unavailable", response.metadata)

    def test_other_failures_still_block(self):
        response = serve(ValueError("boom"))
        self.assertEqual((response.action, response.allowed), ("BLOCK", False))
        self.assertEqual(response.layers[0].status, "error")


if __name__ == "__main__":
    unittest.main()
