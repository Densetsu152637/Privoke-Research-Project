from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from src.classification import PriVokeAction
from src.hosting.analyzer import PromptAnalysis
from src.hosting.models import PromptInspectionRequest
from src import pipeline
from src.classification import Category, ClassificationResult, Sensitivity, Visibility, initialise_unpacked
from src.pipeline import LayerExecution, PipelineAnalysis
from src.v3.limits import OVER_LENGTH_MESSAGE, InputTooLongError


class PipelineSafetyTests(unittest.TestCase):
    def test_detector_error_does_not_fail_open(self) -> None:
        analysis = PipelineAnalysis(
            (LayerExecution("semantic", "error", error="classifier unavailable"),)
        )

        self.assertIsNone(analysis.result)
        self.assertEqual(analysis.action, PriVokeAction.BLOCK)

    def test_detector_error_keeps_existing_block_action(self) -> None:
        analysis = PipelineAnalysis(
            (LayerExecution("semantic", "error", error="classifier unavailable"),)
        )

        self.assertEqual(analysis.action, PriVokeAction.BLOCK)

    def test_detector_error_explains_blocked_analysis(self) -> None:
        execution = PipelineAnalysis(
            (LayerExecution("semantic", "error", error="classifier unavailable"),)
        )
        response = PromptAnalysis(
            request=PromptInspectionRequest(text="test prompt"),
            execution=execution,
            result=execution.result,
            action=execution.action,
            elapsed_ms=1.0,
        ).response()

        self.assertEqual(response["action"], "BLOCK")
        self.assertFalse(response["allowed"])
        self.assertEqual(
            response["reason"],
            "PriVoke could not complete analysis safely.",
        )
        self.assertEqual(response["errors"], ["semantic: classifier unavailable"])


def _result(sensitivity, visibility=Visibility.PU, categories=()):
    return ClassificationResult(initialise_unpacked(sensitivity, visibility, list(categories)), "x", "test",
                                confidence=.99)


class OverLengthUnavailableTests(unittest.TestCase):
    """V3 input above 512 WordPieces: WARN "inspection unavailable"; BLOCK from another layer still wins."""

    UNAVAILABLE = LayerExecution("semantic", "unavailable", error=OVER_LENGTH_MESSAGE)

    def test_semantic_only_is_warn_not_block_or_allow(self) -> None:
        analysis = PipelineAnalysis((self.UNAVAILABLE,))
        self.assertEqual(analysis.action, PriVokeAction.WARN)
        self.assertEqual(analysis.errors, ())
        self.assertEqual(len(analysis.unavailable), 1)

    def test_product_configuration_with_clean_layers_is_warn(self) -> None:
        analysis = PipelineAnalysis((LayerExecution("regex", "ok"), LayerExecution("ner", "ok"), self.UNAVAILABLE))
        self.assertEqual(analysis.action, PriVokeAction.WARN)

    def test_block_from_another_layer_wins(self) -> None:
        block = _result(Sensitivity.S3, Visibility.P0, [Category.HEALTH])
        analysis = PipelineAnalysis((LayerExecution("regex", "ok", (block,)), self.UNAVAILABLE))
        self.assertEqual(block.action(), PriVokeAction.BLOCK)
        self.assertEqual(analysis.action, PriVokeAction.BLOCK)

    def test_other_semantic_failures_keep_failing_closed(self) -> None:
        analysis = PipelineAnalysis((LayerExecution("semantic", "error", error="classifier unavailable"),))
        self.assertEqual(analysis.action, PriVokeAction.BLOCK)
        mixed = PipelineAnalysis((LayerExecution("ner", "error", error="boom"), self.UNAVAILABLE))
        self.assertEqual(mixed.action, PriVokeAction.BLOCK)

    def test_response_carries_a_distinct_reason(self) -> None:
        execution = PipelineAnalysis((self.UNAVAILABLE,))
        response = PromptAnalysis(PromptInspectionRequest(text="t"), execution, None, execution.action, 0.0).response()
        self.assertEqual(response["action"], "WARN")
        self.assertEqual(response["reason"], f"Inspection unavailable: semantic: {OVER_LENGTH_MESSAGE}")
        self.assertEqual(response["metadata"]["inspection_unavailable"], f"semantic: {OVER_LENGTH_MESSAGE}")
        self.assertEqual(len(response["unavailable"]), 1)
        self.assertNotIn("errors", response)
        self.assertEqual(OVER_LENGTH_MESSAGE, "V3 input exceeds 512 native WordPiece tokens including special tokens.")

    def test_execute_layer_maps_only_the_over_length_error(self) -> None:
        def raising(error):
            def detector(text):
                raise error
            return detector
        for error, status in ((InputTooLongError(900), "unavailable"), (ValueError("other failure"), "error"),
                              (RuntimeError("boom"), "error")):
            with mock.patch.object(pipeline, "_detector_for", return_value=raising(error)):
                execution = pipeline._execute_layer("semantic", "text")
            self.assertEqual(execution.status, status)
            self.assertTrue(execution.error)

    def test_analyse_text_semantic_only_over_length_is_warn(self) -> None:
        def detector(text):
            raise InputTooLongError(900)
        with mock.patch.object(pipeline, "_detector_for", return_value=detector):
            analysis = pipeline.analyse_text("padding " * 10, layers=["semantic"])
        self.assertEqual([layer.status for layer in analysis.layers], ["unavailable"])
        self.assertEqual(analysis.action, PriVokeAction.WARN)

    def test_multi_layer_reason_and_metadata_join_every_entry(self) -> None:
        # Two layers report unavailable: the reason and the metadata value list every entry, in layer order.
        text = "V3 input exceeds 512 native WordPiece tokens including special tokens."
        execution = PipelineAnalysis((
            LayerExecution("regex", "ok"),
            LayerExecution("ner", "unavailable", error="second"),
            LayerExecution("semantic", "unavailable", error=OVER_LENGTH_MESSAGE),
        ))
        response = PromptAnalysis(PromptInspectionRequest(text="t"), execution, None, execution.action, 0.0).response()
        joined = f"ner: second; semantic: {OVER_LENGTH_MESSAGE}"
        self.assertEqual(response["action"], "WARN")
        self.assertEqual(response["reason"], "Inspection unavailable: " + joined)
        self.assertEqual(response["metadata"]["inspection_unavailable"], joined)
        self.assertEqual(response["unavailable"], ["ner: second", f"semantic: {OVER_LENGTH_MESSAGE}"])
        self.assertEqual(OVER_LENGTH_MESSAGE, text)

    def test_visibility_hint_with_over_length_input_keeps_the_clean_hinted_classification(self) -> None:
        from src.hosting.analyzer import analyse_prompt
        from src.v3.limits import InputTooLongError

        def detector(text):
            raise InputTooLongError(900)
        request = PromptInspectionRequest(text="padding " * 10, visibility_hint=Visibility.P2)
        with mock.patch.object(pipeline, "_detector_for", return_value=detector):
            analysis = analyse_prompt(request, layers=["semantic"])
        self.assertEqual(analysis.execution.layers[0].status, "unavailable")
        self.assertIsNone(analysis.result)
        # No finding to carry the hint: the response is the clean classification of the hinted visibility, as in Rust.
        response = analysis.response()
        self.assertEqual(response["action"], "WARN")
        self.assertEqual(response["classification"]["visibility"], "P2")

    def test_grpc_response_carries_the_same_contract(self) -> None:
        try:
            from src.hosting.grpc_server import _analysis_response
        except ImportError:
            self.skipTest("generated protobuf modules unavailable")
        execution = PipelineAnalysis((self.UNAVAILABLE,))
        response = _analysis_response(
            PromptAnalysis(PromptInspectionRequest(text="t"), execution, None, execution.action, 0.0))
        self.assertEqual((response.action, response.allowed, response.error), ("WARN", True, ""))
        self.assertEqual(response.layers[0].status, "unavailable")
        self.assertEqual(response.layers[0].error, OVER_LENGTH_MESSAGE)
        self.assertEqual(response.metadata["inspection_unavailable"], f"semantic: {OVER_LENGTH_MESSAGE}")
        self.assertEqual(response.reason, f"Inspection unavailable: semantic: {OVER_LENGTH_MESSAGE}")


if __name__ == "__main__":
    unittest.main()
