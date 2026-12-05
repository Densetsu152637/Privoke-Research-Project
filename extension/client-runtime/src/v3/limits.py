"""Policy error for V3 inputs that do not fit the encoder's single window (no torch import)."""

UNAVAILABLE_STATUS = "unavailable"
INSPECTION_UNAVAILABLE = "Inspection unavailable"
# Cross-language contract (Rust runtimes use the same text): the layer error is exactly this string.
OVER_LENGTH_MESSAGE = "V3 input exceeds 512 native WordPiece tokens including special tokens."


class InputTooLongError(ValueError):
    """The input exceeds 512 native WordPiece tokens and no window geometry override is set.

    The runtime turns this one failure into layer status ``unavailable`` (action WARN, never a silent ALLOW and
    never a BLOCK caused only by length). Every other semantic failure keeps the ``error`` status.
    """

    def __init__(self, tokens, limit=512):
        self.tokens = tokens  # kept out of the message: the text is the cross-language contract
        self.limit = limit
        super().__init__(OVER_LENGTH_MESSAGE)
