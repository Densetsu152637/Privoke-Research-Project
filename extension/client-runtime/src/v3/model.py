"""Native intact pretrained BERT plus deterministic zero affine task heads."""
from __future__ import annotations
import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
import torch
from torch import nn
from transformers import BertConfig, BertModel, BertTokenizerFast
from transformers.modeling_utils import no_init_weights
from safetensors.torch import load_file, save_file
from privoke_model.v3_contract import LABELS, TIERS, digest, validate_manifest
from ..classification import (Category, ClassificationResult, Sensitivity, Visibility, initialise_unpacked,
                              merge_classifications)
from ..detection.preprocessing import normalize_with_offsets

LOGGER = logging.getLogger(__name__)

# Input geometry. The encoder has 512 positions, [CLS] and [SEP] included, so one window holds 510 content
# WordPieces. Inputs of at most that many content tokens always take the single-window path; longer inputs are
# read as overlapping windows (window_starts) instead of refused.
MODEL_MAX_TOKENS = 512
SPECIAL_TOKENS = 2
SINGLE_WINDOW_CONTENT_TOKENS = MODEL_MAX_TOKENS - SPECIAL_TOKENS
# Default long-input window: a full 510 content tokens.
WINDOW_CONTENT_TOKENS = SINGLE_WINDOW_CONTENT_TOKENS
# 128 shared tokens, a quarter of a window: any run of up to WINDOW_OVERLAP_TOKENS + 1 content tokens lies whole
# inside one window, so a sentence-scale identifier with its local context is never seen only cut in two. The
# cost is about WINDOW_CONTENT_TOKENS / WINDOW_STRIDE_TOKENS (1.34x) encoder work per token of long input.
WINDOW_OVERLAP_TOKENS = 128
WINDOW_STRIDE_TOKENS = WINDOW_CONTENT_TOKENS - WINDOW_OVERLAP_TOKENS
# Cost bound: 64 windows cover 510 + 63 * 382 = 24,576 content tokens, above the runtime's default prompt limit
# of 20,000 characters at one WordPiece per character. A longer input is refused (PretrainedV3.window_ids): the
# semantic layer then reports an error, which the runtime treats as a failed layer (fail closed in process).
MAX_WINDOWS = 64
WINDOW_TOKEN_BUDGET = WINDOW_CONTENT_TOKENS + (MAX_WINDOWS - 1) * WINDOW_STRIDE_TOKENS
# Windows of the default size per encoder call; bounds peak activation memory for long inputs.
WINDOW_BATCH = 8


@dataclass(frozen=True)
class WindowGeometry:
    """Window size, overlap and cap for inputs above one window; the single-window path never uses it."""

    content_tokens: int = WINDOW_CONTENT_TOKENS
    overlap_tokens: int = WINDOW_OVERLAP_TOKENS
    max_windows: int = MAX_WINDOWS

    def __post_init__(self):
        if not 0 < self.content_tokens <= SINGLE_WINDOW_CONTENT_TOKENS:
            raise ValueError("Window content must be 1..510 tokens.")
        if not 0 <= self.overlap_tokens < self.content_tokens:
            raise ValueError("Window overlap must be shorter than the window.")
        if self.max_windows < 1:
            raise ValueError("At least one window is required.")

    @property
    def stride_tokens(self):
        return self.content_tokens - self.overlap_tokens

    @property
    def batch(self):
        """Windows per encoder call: about WINDOW_BATCH default windows' worth of tokens."""
        return max(1, WINDOW_BATCH * WINDOW_CONTENT_TOKENS // self.content_tokens)

    @property
    def token_budget(self):
        """Content tokens covered by max_windows windows; longer inputs are refused."""
        return self.content_tokens + (self.max_windows - 1) * self.stride_tokens

    @classmethod
    def for_budget(cls, content_tokens, overlap_tokens, budget=WINDOW_TOKEN_BUDGET):
        """The smallest cap whose windows cover at least ``budget`` content tokens."""
        stride = content_tokens - overlap_tokens
        if stride <= 0:
            raise ValueError("Window overlap must be shorter than the window.")
        return cls(content_tokens, overlap_tokens, 1 + max(0, -(-(budget - content_tokens) // stride)))


DEFAULT_WINDOW_GEOMETRY = WindowGeometry()
_window_geometry = DEFAULT_WINDOW_GEOMETRY


def window_geometry():
    return _window_geometry


def set_window_geometry(geometry):
    """Experiment and test override of the long-input window geometry; returns the previous one.

    The product default is DEFAULT_WINDOW_GEOMETRY; nothing in the runtime calls this.
    """
    global _window_geometry
    if not isinstance(geometry, WindowGeometry):
        raise TypeError("A WindowGeometry is required.")
    previous, _window_geometry = _window_geometry, geometry
    return previous


def window_starts(content_tokens, geometry=None):
    """Content-token offsets of the windows covering ``content_tokens`` tokens.

    One window at 0 when the input fits the single-window path (at most 510 content tokens), whatever the
    geometry. Otherwise a window every ``stride_tokens``, and the last window ends exactly at the end of the
    input, so consecutive windows share at least ``overlap_tokens`` tokens and every window is a full
    ``content_tokens`` long.
    """
    if content_tokens <= SINGLE_WINDOW_CONTENT_TOKENS:
        return [0]
    geometry = geometry or _window_geometry
    last = content_tokens - geometry.content_tokens
    return list(range(0, last, geometry.stride_tokens)) + [last]


def merge_window_predictions(rows):
    """One (classification, confidence) for a long input from its per-window predictions.

    Padding elsewhere in the input cannot outvote a window: the merged classification takes the strongest
    sensitivity, the most private visibility and the union of categories over the windows
    (``merge_classifications``), and the confidence is the largest window confidence. Each input of the action
    policy then only moves toward protection, so the merged action is at least the most protective single-window
    action (BLOCK > WARN > ALLOW), and can exceed it when windows hold complementary evidence.
    """
    rows = list(rows)
    if not rows:
        raise ValueError("No window predictions to merge.")
    return merge_classifications(c for c, _ in rows), max(confidence for _, confidence in rows)


def tensor_hash(tensor):
    return hashlib.sha256(tensor.detach().cpu().contiguous().numpy().tobytes()).hexdigest()

def inventory(state):
    result = {}
    for name, value in state.items():
        if value.dtype != torch.float32 or not torch.isfinite(value).all():
            raise ValueError("Checkpoint requires complete finite float32 tensors.")
        result[name] = {"shape": list(value.shape), "dtype": "F32", "sha256": tensor_hash(value)}
    return result

def native_encoder(config, state):
    # Construction on meta cannot materialize random tensors. Strict assign loads
    # every learned tensor; nonpersistent indexing buffers are installed explicitly.
    with torch.device("meta"), no_init_weights():
        encoder = BertModel(BertConfig(**config), add_pooling_layer=True)
    encoder.load_state_dict(state, strict=True, assign=True)
    encoder.embeddings.position_ids = torch.arange(config["max_position_embeddings"]).expand((1, -1))
    encoder.embeddings.token_type_ids = torch.zeros((1, config["max_position_embeddings"]), dtype=torch.long)
    if any(p.is_meta for p in encoder.parameters()):
        raise ValueError("Pretrained loading left unmaterialized learned tensors.")
    return encoder

class PretrainedV3(nn.Module):
    def __init__(self, config, encoder_state, vocab, *, device="cpu", heads=None):
        super().__init__()
        self.encoder = native_encoder(config, encoder_state)
        hidden = config["hidden_size"]
        self.heads = nn.ParameterDict()
        for task, labels in LABELS.items():
            for part, shape in (("weight", (len(labels), hidden)), ("bias", (len(labels),))):
                name = task + "_" + part
                value = torch.zeros(shape, dtype=torch.float32) if heads is None else heads[name]
                if tuple(value.shape) != shape:
                    raise ValueError("Task head shape mismatch.")
                self.heads[name] = nn.Parameter(value.detach().clone())
        self.tokenizer = BertTokenizerFast(vocab_file=str(vocab), do_lower_case=True,
                                           model_max_length=MODEL_MAX_TOKENS)
        self.device_name = device
        self.to(device)
        self.eval()  # Dropout off, autograd independently enabled by training.

    @classmethod
    def load(cls, manifest, checkpoint, config_file, vocab, *, device="cpu"):
        validate_manifest(manifest)
        for path, key in ((checkpoint, "blob"), (config_file, "config"), (vocab, "vocab")):
            if digest(Path(path).read_bytes()) != manifest[key]:
                raise ValueError("Runtime asset bytes do not match admitted manifest.")
        state = load_file(str(checkpoint), device="cpu")
        if inventory(state) != manifest["tensors"]:
            raise ValueError("Checkpoint inventory/hash mismatch.")
        encoder = {k.removeprefix("encoder."): v for k, v in state.items() if k.startswith("encoder.")}
        heads = {k.removeprefix("heads."): v for k, v in state.items() if k.startswith("heads.")}
        model = cls(json.loads(Path(config_file).read_text()), encoder, vocab, heads=heads, device=device)
        if set(model.state_dict()) != set(state):
            raise ValueError("Checkpoint includes unsupported or missing model keys.")
        return model

    def tokenize(self, texts):
        """One window per text, as ``forward`` and training use it: inputs above MODEL_MAX_TOKENS are refused."""
        normalized = [normalize_with_offsets(text).text for text in texts]
        tokens = self.tokenizer(normalized, padding=True, truncation=False, return_tensors="pt")
        lengths = tokens["attention_mask"].sum(dim=1)
        if bool((lengths > MODEL_MAX_TOKENS).any()):
            raise ValueError("V3 input exceeds 512 native WordPiece tokens including special tokens.")
        return {k: v.to(self.device_name) for k, v in tokens.items()}

    def heads_of(self, pooled):
        return {task: pooled @ self.heads[task + "_weight"].T + self.heads[task + "_bias"] for task in LABELS}

    def forward(self, texts):
        return self.heads_of(self.encoder(**self.tokenize(texts)).pooler_output)

    def content_ids(self, text):
        """WordPiece ids of the normalized text without [CLS] and [SEP], as ``tokenize`` reads it."""
        normalized = normalize_with_offsets(text).text
        return self.tokenizer(normalized, add_special_tokens=False, truncation=False)["input_ids"]

    def window_count(self, text):
        return len(window_starts(len(self.content_ids(text))))

    def window_ids(self, ids, geometry=None):
        """[CLS] + window + [SEP] rows for content ``ids``; more than the geometry's max_windows is refused."""
        geometry = geometry or _window_geometry
        starts = window_starts(len(ids), geometry)
        if len(starts) > geometry.max_windows:
            message = (f"V3 input of {len(ids) + SPECIAL_TOKENS} WordPiece tokens needs {len(starts)} windows, "
                       f"above the cap of {geometry.max_windows}.")
            LOGGER.warning(message)
            raise ValueError(message)
        cls, sep = self.tokenizer.cls_token_id, self.tokenizer.sep_token_id
        size = geometry.content_tokens if len(starts) > 1 else SINGLE_WINDOW_CONTENT_TOKENS
        return torch.tensor([[cls] + ids[start:start + size] + [sep] for start in starts], dtype=torch.long)

    @staticmethod
    def classify_logits(logits):
        """(classification, confidence) per row of head logits: argmax heads, categories at probability 0.5."""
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

    def windowed_prediction(self, ids):
        geometry = _window_geometry
        rows = self.window_ids(ids, geometry)
        per_window = []
        for offset in range(0, len(rows), geometry.batch):
            batch = rows[offset:offset + geometry.batch].to(self.device_name)
            pooled = self.encoder(input_ids=batch, attention_mask=torch.ones_like(batch),
                                  token_type_ids=torch.zeros_like(batch)).pooler_output
            per_window.extend(self.classify_logits(self.heads_of(pooled)))
        return merge_window_predictions(per_window)

    def predictions(self, texts):
        """(classification, confidence) per text.

        Texts that fit one window go through ``forward`` together in one batch, exactly as before windowing, so
        their outputs are bit-identical to the single-window model. Longer texts are read as overlapping windows
        and merged by ``merge_window_predictions``.
        """
        texts = list(texts)
        ids = [self.content_ids(text) for text in texts]
        short = [i for i, row in enumerate(ids) if len(row) <= SINGLE_WINDOW_CONTENT_TOKENS]
        result = [None] * len(texts)
        with torch.no_grad():
            if short:
                for i, row in zip(short, self.classify_logits(self([texts[i] for i in short]))):
                    result[i] = row
            for i, row in enumerate(ids):
                if result[i] is None:
                    result[i] = self.windowed_prediction(row)
        return result

    def findings(self, text, identity):
        classification, confidence = self.predictions([text])[0]
        if classification.sensitivity() == Sensitivity.S0 and not classification.categories() and classification.visibility() == Visibility.PU:
            return []
        return [ClassificationResult(classification=classification, section_of_text=text,
            span=(0, len(text)) if text else None, confidence=confidence,
            reasoning="Experimental pretrained v3 contextual classification.", metadata=identity)]

    def export(self, path):
        state = {k: v.detach().cpu().contiguous() for k, v in self.state_dict().items()}
        save_file(state, str(path))
        return inventory(state)
