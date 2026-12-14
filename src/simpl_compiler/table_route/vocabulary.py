"""Bind installed method spellings to operations by domain-separated digest."""

from __future__ import annotations

from functools import lru_cache

from simpl_compiler.dataset.atoms import (
    ATOM_FIELD_CLASS,
    ATOM_MODE_CLASS,
    ATOM_QUALIFIER_CLASS,
    ATOM_TARGET_CLASS,
    atom_identity_digest,
)

DIRECTIVE_STANDARD = "590f9f572782c4f546e7a859529e27c8e27d0260e1a739c9e7d34658d4a52cff"
# The standard list that also keeps the parameters stated empty.
DIRECTIVE_STANDARD_WITH_EMPTY = "1d14844f99a06f9a0b19c8faace3f2a279646a6c065c12277ac96fea22d12047"
DIRECTIVE_TRIM_FRONT = "c9e5abb14541d9365847ac8462803fc6bc9c2afecc5d20b9fefd109a8c9425f6"

MODE_HEAD = "1512756a9a3e76aaa8a2b80a52d3f45fb9afea8924cb0d9d4a0389ee09d1c940"
INSERTION_MODES = frozenset(
    {
        MODE_HEAD,
        "c6a81177eb592fbe7244a58328d71fce14d771dde48a5c1202fc585ef2075559",
        "594b20de870b6a762fbf1537da48917003228ce3e1fe9b8f6a8353ae640451a8",
        "a710ec05e3315ded30d3a519eb3207933ee35cc270ff92a0a4f070d52c59d14e",
        "aae2760693d9c98ca4b1b7811d1ee93e53a37c5106d13bc39cf32aa002c28f30",
    }
)

QUALIFIER_START = "118a75e8f76f2e7b951613844f66426041427f6267334edac6419689d171274c"
QUALIFIER_END = "3d31933d230c353ff76bd0386fd4c9e94ed04e6b0900ee2598cd9128b25a5519"

FUNCTION_COUNT = "45837ab8656ea2b545913c402b47eb48c3780b581d3a91cd1bfb7d99536b9e77"
FUNCTION_PARAMETER = "78b5ac7ec6d2b3e483104ae069913804a7d6f936ce60838075dd5ef656d09207"
FUNCTION_NAMED_VALUE = "2efd8db54c64ca7388f05edff0ba13d206b899f855b68007c0483368f59fc406"

# Storage: as an assignment it sizes the symbol's stored memory, as a call it reads an offset.
STORAGE = "f140ed1ae3d3390d515b8fa1bd1e03f5de9f3601232ab72e38838b4a9730a369"

# Declared target widths, as field tags; a statement without a target is a word.
_TAG_BYTE, _TAG_WORD, _TAG_DWORD = 0, 1, 2
TARGET_TAGS = {
    "8fb6a0746579425094a99f741af8e7e5392903edb0d96590a447073fb1ef1e5d": _TAG_BYTE,
    "ce18109106716bb9b2615469bdbb8f27ebe99f1b907bf0db7b43317dc241f40c": _TAG_WORD,
    "229424ffae41aa19017cfac5932fa2577997a08a7bbfc1b4df6b3d09540b8327": _TAG_DWORD,
}
DEFAULT_TARGET_TAG = _TAG_WORD

PIN_VISIBLE = "pin"
PIN_PHANTOM_ANALOG = "phantom-analog"
PIN_OPERATIONS = {
    "4615a23d4d89e3fb1b67e77d73ceb76bb94b0c4e2443a4962d01bf5224b1ae7f": PIN_VISIBLE,
    "742b8c3992ad3254e240bc97a45d8c99a771f63a5a546aeb845a327e98ba97a0": PIN_PHANTOM_ANALOG,
}

PARAMETER_PARTITION_ALL = "list-sizes-cumulative"
PARAMETER_PARTITION_FIRST = "list-sizes-first"
# A parameter as the programmer entered it, written with the parameters that lead the record.
PARAMETER_AS_ENTERED = "parameter-as-entered"
PARAMETER_OPERATIONS: dict[str, str] = {
    "9042ea8588bed2fb9ebb07b2d4655bacaca4e3a392a0f9d646b45908c2cd75b9": PARAMETER_PARTITION_ALL,
    "99a09d2395258c80e9cf883e12dc7584a71c99fafaf68cf42557a59eb0fd1479": PARAMETER_PARTITION_FIRST,
    "24a6543f110bee504aedab2fb06d3b293dae528703a73e1392df58d958ff98be": PARAMETER_AS_ENTERED,
}

# Device-record operations: what each parameter-table token of a device symbol writes.
DEVICE_OPERATIONS = {
    "74ca16e604b146850a87eb61da747a037efb189fa2f17b422144a7bca5e531fc": "slot-or-network-id",
    "211983a9c7d9ce86bdabbbf46d344d9cc435acb3d158e7cad45b376696296f5e": "parent-index",
    "0694b20bd42bc0210c09a35b1be0e7ceb705c7afbe30acac3e7a6ae245172654": "helper-count",
    "e4e8e9bf0ccdf5d2a7dfee29d9d87675320c0148e159add266811a012163d2e8": "child-array-size",
    "de57ee79a8db24c3d0c7d38b4408f8cc1e40f6334be36bfc725596f67fe83a0e": "capabilities-1",
    "23cf0de6d167bee12876a1bc035668f8138418281bb64fc25fed815f842ddf90": "capabilities-2",
    "d55a7f3411fc28aa2d50bc5746fc277616ee57e5591739a9aa41aa04fd747b33": "capabilities-3",
    "e29d7df19351d0016c4fa315eb3656367dd6f7b5f00ecc0fd50b96799a568804": "parent-type",
    "c72cad23881a641a5d86c72589ed8d8a18c12c458f97833c081702963161a753": "registration-flags",
    "318d9301725f6de8ccf75b2d648789fe390f6b9aed8bd933d0ddc58fbf32a031": "exclusive-bits",
    "79e6cd8d03ae50b6c2d42f90e0f8dc9cab90de6488ebecce9e32a0024d1c9883": "gateway-exclusive-bits",
    "73c4ae2b98236d3a8a94ae9233c61b6caf74ff9014d83c9a4b4e9d5a242c22f7": "offset-input-1",
    "8ca8fa4bf5f27ebabff9f93bf3bf68ca0618e571457d19257a9c5749e91875f2": "offset-input-2",
    "41001e650b7141f22a210fb65569ed58fd77d0a97ee41ac32e321b7d1bd3de28": "offset-input-3",
    "e69782e0603897fc4ee1e9b920ee0801edf1e8056bf3832de84ba5d2ef800633": "offset-output-1",
    "cbba23b9fa629ce2720aedd130bf626136ab8a9ea3bf3f6c9a11181bd4a079b8": "offset-output-2",
    "62734916720afeb59e75a0e7f4347ccd4e33a7dbd869d91933fff906aba48b62": "offset-output-3",
    "def0ee7c14878308b0e86b90578d3688f7e63e2a770ce8869ee7707ca794f9d4": "permanent-string-size",
    "17a930791ed4ed9b65dd8422a373efc098e465edf9ae533c99dbe493671d2d76": "complex-object-id",
    "cf4e3e91c5ead78f6bf593b60a3a995056fd554742d90d11ca806647c69ea1c2": "extension-children",
    "7410db8c4ef272c085fad4009fc225385a54c4b28e0a6da6ad98500b52076e35": "port-interval",
    "5cf7e16fb7e3c558571ac332f449977c3446ae8dec388a0dac850c1096543370": "port-settings",
    "48dd2e90f4f542f6dbaa77af1124fc115f99d74caf43930e77402e2ae2c24020": "fixed-parameter-count",
    "e05ceb3b21ea14a4d6dbc3a4e1543194ebda808abf249674abcb40ba2f1843ea": "variable-parameter-count",
    "4597ec8e561ecc672b135b2775fffe891214ceef0225df3b49323d060e159491": "card-number",
    "4dd8b406e2a4fcb3126fd032370b9a86c628887ebc659e2f7c46448959ec9620": "card-name",
    "c3a361ed7defae387c687d1c1326cee5f12e7924aeaba41bcdd5cf764b6b5af4": "id-with-device-name",
}

# Library label of a pin that only spaces the drawing and is not compiled.
SPACER_CUE = "[~UNUSED~]"
# Library label of an unused pin that still carries a signal of its own.
PHANTOM_CUE = "[~UNUSED_PHANTOM~]"
# Labels that open or close a group of pins in the drawing; they are not compiled either.
GROUP_MARKERS = ("[~BEGINGROUP~]", "[~ENDGROUP~]")
# The same markers for a group of pins the drawing holds fixed.
FIXED_GROUP_MARKERS = ("[~BEGINGROUPFIXED~]", "[~ENDGROUPFIXED~]")


@lru_cache(maxsize=4096)
def field_digest(spelling: str) -> str:
    return atom_identity_digest(ATOM_FIELD_CLASS, spelling.lower())


@lru_cache(maxsize=256)
def mode_digest(spelling: str) -> str:
    return atom_identity_digest(ATOM_MODE_CLASS, spelling.lower())


@lru_cache(maxsize=256)
def qualifier_digest(spelling: str) -> str:
    return atom_identity_digest(ATOM_QUALIFIER_CLASS, spelling.lower())


@lru_cache(maxsize=256)
def target_digest(spelling: str) -> str:
    return atom_identity_digest(ATOM_TARGET_CLASS, spelling.lower())
