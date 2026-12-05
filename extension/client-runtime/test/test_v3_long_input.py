"""V3 inputs above one 512-token window: window geometry, cap, aggregation and single-window exactness.

A tiny synthetic BERT (seeded random weights, eleven-word vocabulary) exercises the real PretrainedV3 code paths;
it is mechanics evidence only, not model quality.
"""
import itertools
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import torch
from transformers import BertConfig, BertModel

from privoke_model.v3_contract import LABELS
from src.classification import (Category, ClassificationResult, PriVokeAction, Sensitivity, Visibility,
                                initialise_unpacked)
from src.v3 import model as v3
from src.v3.limits import OVER_LENGTH_MESSAGE, InputTooLongError
from src.v3.model import (DEFAULT_WINDOW_GEOMETRY, MAX_WINDOWS, MODEL_MAX_TOKENS, SINGLE_WINDOW_CONTENT_TOKENS,
                          WINDOW_CONTENT_TOKENS, WINDOW_OVERLAP_TOKENS, WINDOW_STRIDE_TOKENS, WINDOW_TOKEN_BUDGET,
                          PretrainedV3, WindowGeometry, merge_window_predictions, set_window_geometry, window_starts)

SHORTER = (WindowGeometry.for_budget(254, 64), WindowGeometry.for_budget(126, 32))

VOCAB = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]", "hello", "world", "alice", "lives", "in", "paris"]
CONFIG = {"vocab_size": len(VOCAB), "hidden_size": 8, "num_hidden_layers": 1, "num_attention_heads": 2,
          "intermediate_size": 16, "max_position_embeddings": MODEL_MAX_TOKENS, "type_vocab_size": 2}


def tiny_model(directory: Path) -> PretrainedV3:
    torch.manual_seed(20261202)
    encoder = BertModel(BertConfig(**CONFIG), add_pooling_layer=True).state_dict()
    heads = {}
    for task, labels in LABELS.items():
        heads[task + "_weight"] = torch.randn(len(labels), CONFIG["hidden_size"]) * 4
        heads[task + "_bias"] = torch.randn(len(labels))
    vocab = directory / "vocab.txt"
    vocab.write_text("\n".join(VOCAB) + "\n", encoding="utf-8")
    return PretrainedV3(CONFIG, encoder, vocab, heads=heads)


def legacy_predictions(model, texts):
    """The pre-windowing PretrainedV3.predictions (revision 0395493), kept as the exactness oracle."""
    with torch.no_grad():
        logits = model(texts)
        sensitivity = logits["sensitivity"].softmax(-1).cpu()
        visibility = logits["visibility"].softmax(-1).cpu()
        categories = logits["category"].sigmoid().cpu()
    result = []
    for s, v, c in zip(sensitivity, visibility, categories):
        classification = initialise_unpacked(Sensitivity[LABELS["sensitivity"][int(s.argmax())]],
            Visibility[LABELS["visibility"][int(v.argmax())]],
            [Category[name] for name, probability in zip(LABELS["category"], c) if probability >= .5])
        confidence = round(min(max(float(torch.cat((s, c)).max()), 0.0), .999), 3)
        result.append((classification, confidence))
    return result


def packed(rows):
    return [(classification.pack(), confidence) for classification, confidence in rows]


def words(count: int, seed: int = 0) -> str:
    rng = random.Random(seed)
    return " ".join(rng.choice(VOCAB[5:]) for _ in range(count))


def action(classification, confidence):
    return ClassificationResult(classification, "", "test", confidence=confidence).action()


class WindowGeometryTests(unittest.TestCase):
    def test_constants_fit_the_encoder(self):
        self.assertEqual(WINDOW_CONTENT_TOKENS, MODEL_MAX_TOKENS - 2)
        self.assertEqual(WINDOW_STRIDE_TOKENS, WINDOW_CONTENT_TOKENS - WINDOW_OVERLAP_TOKENS)
        self.assertGreater(WINDOW_STRIDE_TOKENS, 0)

    def test_boundaries_511_512_513_tokens_with_special_tokens(self):
        self.assertEqual(window_starts(509), [0])   # 511 tokens
        self.assertEqual(window_starts(510), [0])   # 512 tokens: still one window
        self.assertEqual(window_starts(511), [0, 1])  # 513 tokens: two windows, last one ends at the input end

    def test_windows_cover_every_token_overlap_and_keep_short_spans_whole(self):
        span = WINDOW_OVERLAP_TOKENS + 1
        for n in itertools.chain(range(511, 1400, 37), (WINDOW_CONTENT_TOKENS + WINDOW_STRIDE_TOKENS,
                                                         WINDOW_CONTENT_TOKENS + WINDOW_STRIDE_TOKENS + 1, 24_576)):
            with self.subTest(n=n):
                starts = window_starts(n)
                self.assertEqual(starts[0], 0)
                self.assertEqual(starts[-1] + WINDOW_CONTENT_TOKENS, n)
                self.assertEqual(starts, sorted(set(starts)))
                for a, b in zip(starts, starts[1:]):
                    self.assertGreaterEqual(a + WINDOW_CONTENT_TOKENS - b, WINDOW_OVERLAP_TOKENS)
                    self.assertLessEqual(b - a, WINDOW_STRIDE_TOKENS)
                for first in range(0, n - span + 1, 7):
                    self.assertTrue(any(s <= first and first + span <= s + WINDOW_CONTENT_TOKENS for s in starts))

    def test_cap_boundary(self):
        largest = WINDOW_CONTENT_TOKENS + (MAX_WINDOWS - 1) * WINDOW_STRIDE_TOKENS
        self.assertEqual(len(window_starts(largest)), MAX_WINDOWS)
        self.assertEqual(len(window_starts(largest + 1)), MAX_WINDOWS + 1)

    def test_default_geometry_is_the_documented_constants(self):
        self.assertEqual(DEFAULT_WINDOW_GEOMETRY, WindowGeometry(510, 128, 64))
        self.assertIsNone(v3.window_geometry())  # windowing is off by default: experiment override only
        self.assertEqual(WINDOW_TOKEN_BUDGET, 24_576)
        self.assertEqual(DEFAULT_WINDOW_GEOMETRY.batch, 8)
        self.assertEqual(WindowGeometry.for_budget(510, 128), DEFAULT_WINDOW_GEOMETRY)

    def test_shorter_geometries_keep_the_token_budget(self):
        self.assertEqual([(g.content_tokens, g.overlap_tokens, g.max_windows) for g in SHORTER],
                         [(254, 64, 130), (126, 32, 262)])
        for geometry in SHORTER:
            with self.subTest(geometry=geometry):
                self.assertGreaterEqual(geometry.token_budget, WINDOW_TOKEN_BUDGET)
                smaller = WindowGeometry(geometry.content_tokens, geometry.overlap_tokens, geometry.max_windows - 1)
                self.assertLess(smaller.token_budget, WINDOW_TOKEN_BUDGET)
                self.assertEqual(len(window_starts(geometry.token_budget, geometry)), geometry.max_windows)

    def test_invalid_geometries_are_refused(self):
        for args in ((0, 0, 1), (511, 128, 64), (126, 126, 10), (126, -1, 10), (126, 32, 0)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                WindowGeometry(*args)
        with self.assertRaises(TypeError):
            set_window_geometry((126, 32, 262))

    def test_shorter_windows_apply_only_above_one_window(self):
        for geometry in SHORTER:
            span = geometry.overlap_tokens + 1
            with self.subTest(geometry=geometry):
                self.assertEqual(window_starts(SINGLE_WINDOW_CONTENT_TOKENS, geometry), [0])
                self.assertEqual(window_starts(1, geometry), [0])
                for n in (511, 600, 1000, 1631, 4000):
                    starts = window_starts(n, geometry)
                    self.assertEqual(starts[0], 0)
                    self.assertEqual(starts[-1] + geometry.content_tokens, n)
                    for a, b in zip(starts, starts[1:]):
                        self.assertGreaterEqual(a + geometry.content_tokens - b, geometry.overlap_tokens)
                    for first in range(0, n - span + 1, 5):
                        self.assertTrue(any(s <= first and first + span <= s + geometry.content_tokens
                                            for s in starts))


class AggregationTests(unittest.TestCase):
    def test_merged_action_is_never_weaker_than_any_window(self):
        rng = random.Random(20261202)
        categories = list(Category)
        for _ in range(3000):
            rows = []
            for _ in range(rng.randint(2, 5)):
                classification = initialise_unpacked(rng.choice(list(Sensitivity)), rng.choice(list(Visibility)),
                                                     rng.sample(categories, rng.randint(0, 3)))
                rows.append((classification, round(rng.uniform(.25, .999), 3)))
            merged = action(*merge_window_predictions(rows))
            self.assertGreaterEqual(merged.value, max(action(*row).value for row in rows))

    def test_one_sensitive_window_is_not_diluted_by_benign_windows(self):
        benign = (initialise_unpacked(Sensitivity.S0, Visibility.PU, []), .99)
        sensitive = (initialise_unpacked(Sensitivity.S3, Visibility.P3, [Category.FINANCIAL]), .9)
        for position in range(4):
            rows = [benign] * 3
            rows.insert(position, sensitive)
            self.assertEqual(action(*merge_window_predictions(rows)), PriVokeAction.BLOCK)

    def test_complementary_windows_combine(self):
        identity = (initialise_unpacked(Sensitivity.S1, Visibility.PU, [Category.IDENTITY]), .8)
        location = (initialise_unpacked(Sensitivity.S1, Visibility.PU, [Category.LOCATION]), .8)
        self.assertEqual(action(*identity), PriVokeAction.ALLOW)
        self.assertEqual(action(*location), PriVokeAction.ALLOW)
        self.assertEqual(action(*merge_window_predictions([identity, location])), PriVokeAction.WARN)

    def test_low_confidence_window_takes_the_largest_confidence(self):
        unsure = (initialise_unpacked(Sensitivity.S3, Visibility.PU, []), .45)
        sure = (initialise_unpacked(Sensitivity.S0, Visibility.PU, []), .97)
        self.assertEqual(action(*unsure), PriVokeAction.WARN)
        self.assertEqual(action(*merge_window_predictions([unsure, sure])), PriVokeAction.BLOCK)

    def test_empty_merge_is_refused(self):
        with self.assertRaises(ValueError):
            merge_window_predictions([])


class ModelWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        torch.set_num_threads(1)
        cls.temporary = tempfile.TemporaryDirectory()
        cls.model = tiny_model(Path(cls.temporary.name))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        # These tests exercise the windowed read, which exists only as an experiment override.
        self.previous = set_window_geometry(DEFAULT_WINDOW_GEOMETRY)
        self.addCleanup(set_window_geometry, self.previous)

    def test_single_window_inputs_are_bit_identical_to_the_legacy_path(self):
        texts = ["", "hello", words(40, 1), words(300, 2), words(WINDOW_CONTENT_TOKENS - 1, 3),
                 words(WINDOW_CONTENT_TOKENS, 4)]
        self.assertEqual(len(self.model.content_ids(texts[-1])), WINDOW_CONTENT_TOKENS)
        self.assertEqual(packed(self.model.predictions(texts)), packed(legacy_predictions(self.model, texts)))
        for text in texts:
            self.assertEqual(self.model.window_count(text), 1)
            self.assertEqual(packed(self.model.predictions([text])), packed(legacy_predictions(self.model, [text])))

    def test_first_over_length_input_is_windowed_instead_of_refused(self):
        text = words(WINDOW_CONTENT_TOKENS + 1, 5)  # 513 tokens with [CLS] and [SEP]
        with self.assertRaises(ValueError):
            self.model.tokenize([text])  # the single-window training path still refuses it
        self.assertEqual(self.model.window_count(text), 2)
        [(classification, confidence)] = self.model.predictions([text])
        self.assertEqual((classification.pack(), confidence), self.expected(text))

    def test_long_input_matches_independent_per_window_scoring(self):
        for count in (900, 1631):
            text = words(count, count)
            with self.subTest(tokens=count + 2):
                self.assertEqual(packed(self.model.predictions([text])), [self.expected(text)])

    def test_mixed_batch_keeps_short_texts_on_the_single_window_batch(self):
        short_a, short_b, long = words(20, 6), words(200, 7), words(1200, 8)
        mixed = self.model.predictions([short_a, long, short_b])
        alone = self.model.predictions([short_a, short_b])
        self.assertEqual(packed([mixed[0], mixed[2]]), packed(alone))
        self.assertEqual(packed([mixed[1]]), [self.expected(long)])

    def test_findings_on_long_input_span_the_whole_text(self):
        text = words(1000, 9)
        findings = self.model.findings(text, {"model_id": "tiny"})
        for finding in findings:
            self.assertEqual(finding.span, (0, len(text)))

    def test_cap_refuses_and_logs_beyond_max_windows(self):
        largest = WINDOW_CONTENT_TOKENS + (MAX_WINDOWS - 1) * WINDOW_STRIDE_TOKENS
        rows = self.model.window_ids([5] * largest)
        self.assertEqual(tuple(rows.shape), (MAX_WINDOWS, MODEL_MAX_TOKENS))
        self.assertTrue(bool((rows[:, 0] == 2).all() and (rows[:, -1] == 3).all()))
        with self.assertLogs(v3.LOGGER, "WARNING"), self.assertRaisesRegex(ValueError, "cap of 64"):
            self.model.window_ids([5] * (largest + 1))
        with self.assertRaisesRegex(ValueError, "cap of 64"):
            self.model.predictions(["hello " * (largest + 1)])

    def test_geometry_override_windows_long_inputs_and_leaves_short_inputs_bit_identical(self):
        short = ["", "hello", words(300, 2), words(WINDOW_CONTENT_TOKENS, 4)]
        long = [words(WINDOW_CONTENT_TOKENS + 1, 5), words(900, 900), words(1631, 1631)]
        for geometry in SHORTER:
            previous = set_window_geometry(geometry)
            try:
                with self.subTest(geometry=geometry):
                    self.assertEqual(packed(self.model.predictions(short)), packed(legacy_predictions(self.model, short)))
                    for text in short:
                        self.assertEqual(self.model.window_count(text), 1)
                    for text in long:
                        ids = self.model.content_ids(text)
                        self.assertEqual(self.model.window_count(text), len(window_starts(len(ids), geometry)))
                        self.assertEqual(tuple(self.model.window_ids(ids).shape[1:]), (geometry.content_tokens + 2,))
                        self.assertEqual(packed(self.model.predictions([text])), [self.expected(text, geometry)])
                    largest = geometry.token_budget
                    with self.assertLogs(v3.LOGGER, "WARNING"),                             self.assertRaisesRegex(ValueError, f"cap of {geometry.max_windows}"):
                        self.model.window_ids([5] * (largest + 1))
            finally:
                set_window_geometry(previous)
        self.assertEqual(v3.window_geometry(), DEFAULT_WINDOW_GEOMETRY)  # restored to the setUp override

    def expected(self, text, geometry=DEFAULT_WINDOW_GEOMETRY):
        """Each window scored alone through the encoder, merged by the documented rule."""
        ids = self.model.content_ids(text)
        rows = []
        with torch.no_grad():
            for start in window_starts(len(ids), geometry):
                window = torch.tensor([[2] + ids[start:start + geometry.content_tokens] + [3]])
                pooled = self.model.encoder(input_ids=window).pooler_output
                rows.extend(self.model.classify_logits(self.model.heads_of(pooled)))
        classification, confidence = merge_window_predictions(rows)
        return classification.pack(), confidence


class DefaultPolicyTests(unittest.TestCase):
    """Default path (no override): inputs above 512 WordPieces are unavailable for inspection, never read."""

    @classmethod
    def setUpClass(cls):
        torch.set_num_threads(1)
        cls.temporary = tempfile.TemporaryDirectory()
        cls.model = tiny_model(Path(cls.temporary.name))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.assertIsNone(v3.window_geometry())

    def test_over_512_raises_the_distinct_unavailable_error(self):
        for count in (WINDOW_CONTENT_TOKENS + 1, 900):
            text = words(count, count)
            for call in (lambda: self.model.predictions([text]), lambda: self.model.findings(text, {}),
                         lambda: self.model.window_count(text), lambda: self.model.tokenize([text])):
                with self.assertRaises(InputTooLongError) as caught:
                    call()
                self.assertEqual(str(caught.exception), OVER_LENGTH_MESSAGE)
                self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(caught.exception.tokens, 902)

    def test_a_long_text_anywhere_in_a_batch_is_refused_before_any_forward_pass(self):
        batch = ["hello", words(20, 1), words(900, 2), "world"]
        with mock.patch.object(PretrainedV3, "forward", side_effect=AssertionError("forward ran")):
            with self.assertRaises(InputTooLongError):
                self.model.predictions(batch)

    def test_window_ids_has_no_geometry_argument_and_refuses_without_the_override(self):
        with self.assertRaises(TypeError):
            self.model.window_ids([5] * 600, DEFAULT_WINDOW_GEOMETRY)
        with self.assertRaises(InputTooLongError):
            self.model.window_ids([5] * 600)
        self.assertEqual(tuple(self.model.window_ids([5] * 10).shape), (1, 12))

    def test_512_and_below_are_unchanged(self):
        texts = ["", "hello", words(300, 2), words(WINDOW_CONTENT_TOKENS, 4)]  # last one is exactly 512 tokens
        self.assertEqual(packed(self.model.predictions(texts)), packed(legacy_predictions(self.model, texts)))
        for text in texts:
            self.assertEqual(self.model.window_count(text), 1)

    def test_windowing_is_reachable_only_through_the_override(self):
        text = words(900, 900)
        with self.assertRaises(InputTooLongError):
            self.model.predictions([text])
        previous = set_window_geometry(DEFAULT_WINDOW_GEOMETRY)
        try:
            self.assertEqual(len(self.model.predictions([text])), 1)
        finally:
            set_window_geometry(previous)
        with self.assertRaises(InputTooLongError):
            self.model.predictions([text])


if __name__ == "__main__":
    unittest.main()
