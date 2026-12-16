"""Characters that may appear in an approval summary field.

The bytes that are hashed are the bytes that were submitted. This module
does not rewrite a value. A value that is not already NFC is rejected.
Ordinary printable text is accepted, including non-ASCII letters such as
Hangul, and the normal space U+0020.

Rejected code points:
  Unicode categories Cc, Cf, Zl, Zp, Co, Cs, and Cn.
  U+FEFF and U+00AD, named here so those two do not depend on a later
  category change.
  Any other space (category Zs other than U+0020), including U+00A0 and
  U+3000. These are rejected in every summary field, including a target,
  a host, and a path. They are not folded to U+0020.

This check does not compare letters across scripts. A letter that looks
like a Latin letter is ordinary text and is accepted. That limit is
stated in docs/APPROVAL_SUMMARY.md.
"""
import unicodedata


SUMMARY_FORBIDDEN_CHAR = "SUMMARY_FORBIDDEN_CHAR"
SUMMARY_NOT_NFC = "SUMMARY_NOT_NFC"

# Cc controls, Cf format, Zl/Zp separators, Co private use, Cs surrogates,
# Cn unassigned. U+FEFF and U+00AD are also Cf; they are listed explicitly.
FORBIDDEN_CATEGORIES = frozenset(("Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"))
EXPLICIT_CODEPOINTS = frozenset((0xFEFF, 0x00AD))


class TextRuleError(Exception):
    """A summary field failed the shared character rule.

    reason is the denial code. codepoint is U+XXXX when one character
    was rejected. The message is the code, or the code plus that label.
    """

    def __init__(self, reason, codepoint=None):
        self.reason = reason
        self.codepoint = codepoint
        if codepoint:
            super().__init__("%s %s" % (reason, codepoint))
        else:
            super().__init__(reason)


def codepoint_label(code):
    """U+ plus at least four uppercase hex digits."""
    return "U+%04X" % code


def check_summary_text(value):
    """Raise TextRuleError when value must not be shown or hashed.

    value must be a str. It is not rewritten. A non-NFC string is
    SUMMARY_NOT_NFC. A rejected character is SUMMARY_FORBIDDEN_CHAR
    and the message names that code point.
    """
    if type(value) is not str:
        raise TextRuleError(SUMMARY_FORBIDDEN_CHAR)
    for ch in value:
        code = ord(ch)
        category = unicodedata.category(ch)
        if (code in EXPLICIT_CODEPOINTS
                or category in FORBIDDEN_CATEGORIES
                or (category == "Zs" and code != 0x20)):
            raise TextRuleError(SUMMARY_FORBIDDEN_CHAR, codepoint_label(code))
    if unicodedata.normalize("NFC", value) != value:
        raise TextRuleError(SUMMARY_NOT_NFC)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise TextRuleError(SUMMARY_FORBIDDEN_CHAR)
