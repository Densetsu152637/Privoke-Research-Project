"""V3 inputs above 512 WordPiece tokens are unavailable for inspection (InputTooLongError), never truncated or read.

A tiny synthetic BERT (seeded random weights, eleven-word vocabulary) exercises the real PretrainedV3 code paths;
it is mechanics evidence only, not model quality.
"""
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import torch
from transformers import BertConfig, BertModel

from privoke_model.v3_contract import LABELS
from src.classification import Category, Sensitivity, Visibility, initialise_unpacked
from src.v3.limits import OVER_LENGTH_MESSAGE, InputTooLongError
from src.v3.model import MODEL_MAX_TOKENS, SINGLE_WINDOW_CONTENT_TOKENS, PretrainedV3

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
    """The single-window PretrainedV3.predictions, kept as the exactness oracle."""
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


class OverLengthPolicyTests(unittest.TestCase):
    """Inputs above 512 WordPieces are unavailable for inspection, never read."""

    @classmethod
    def setUpClass(cls):
        torch.set_num_threads(1)
        cls.temporary = tempfile.TemporaryDirectory()
        cls.model = tiny_model(Path(cls.temporary.name))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_over_512_raises_the_distinct_unavailable_error(self):
        for count in (SINGLE_WINDOW_CONTENT_TOKENS + 1, 900):
            text = words(count, count)
            for call in (lambda: self.model.predictions([text]), lambda: self.model.findings(text, {}),
                         lambda: self.model.tokenize([text])):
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

    def test_512_and_below_are_unchanged(self):
        texts = ["", "hello", words(300, 2), words(SINGLE_WINDOW_CONTENT_TOKENS, 4)]  # last one is exactly 512 tokens
        self.assertEqual(packed(self.model.predictions(texts)), packed(legacy_predictions(self.model, texts)))


if __name__ == "__main__":
    unittest.main()
