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


def serve(error, hint=""):
    server = object.__new__(runtime_server.RuntimeServer)
    server.lock = threading.Lock()
    server.cache = {"sha": (MANIFEST, Model(error))}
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

    def test_invalid_hint_is_an_in_band_error_not_an_exception(self):
        for error in (InputTooLongError(900), ValueError("boom")):
            response = serve(error, "p2")
            self.assertEqual((response.action, response.allowed), ("BLOCK", False))
            self.assertIn("KeyError", response.error)
            self.assertEqual(response.layers[0].status, "error")

    def test_other_failures_still_block(self):
        response = serve(ValueError("boom"))
        self.assertEqual((response.action, response.allowed), ("BLOCK", False))
        self.assertEqual(response.layers[0].status, "error")


if __name__ == "__main__":
    unittest.main()
