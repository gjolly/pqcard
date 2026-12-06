from collections.abc import Sequence

from .pcsc.PCSCReader import Reader

def readers() -> Sequence[Reader]: ...
