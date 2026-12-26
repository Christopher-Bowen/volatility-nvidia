"""Explicit channel support policy and source routes, separate from decoding.

A profile selects algorithms, capabilities and pinned generated definitions.
Shared algorithms do not enable neighbouring chips. Driver/NVOC layouts remain
under the independent ISF contract and structural attribution gates.
"""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable

from . import subcontext


TAGS = ("550.163.01", "570.133.07", "580.178.04")


@dataclass(frozen=True)
class HardwareSource:
    manual: str
    linux_device: str
    linux_fifo: str
    linux_channel: str
    linux_ramfc: str
    class_name: str
    class_header: str


@dataclass(frozen=True)
class SavedPacketLayout:
    name: str
    method_fifo_slots: tuple[int, ...]
    prefetched_slots: tuple[int, ...]


# The numbered fields are checked against each chip's pinned manual by the
# generator and again when loading. Shared slots do not imply shared bit values.
TU_GA_PACKET_STATE = SavedPacketLayout("turing_ampere_saved_packet", (0, 1, 2, 3), (0, 1, 2, 3))


@dataclass(frozen=True)
class UserdLayout:
    """Source-backed capabilities; no live USERD sampling is performed here."""
    location: str
    counter_fields: tuple[str, ...] = ("NV_RAMUSERD_GP_GET", "NV_RAMUSERD_GP_PUT")


@dataclass(frozen=True)
class ChannelProfile:
    chip: str
    channel_class: int
    source: HardwareSource
    userd: UserdLayout
    method_crc_saved: bool
    packet_layout: SavedPacketLayout = TU_GA_PACKET_STATE
    subcontext_decoder: Callable = subcontext.decode
    tags: tuple[str, ...] = TAGS

    def validate(self, document: dict) -> None:
        """Reject a swapped profile, class, unsupported tag or missing capability."""
        fields = document["fields"]
        if (document["tag"] not in self.tags or document["supported_chips"] != [self.chip]
                or fields["NV_PPBDMA_SIGNATURE_HW_HOST_CLASS_ID"] != self.channel_class):
            raise ValueError(f"channel profile/source mismatch for {self.chip}")
        if tuple(document["method_fifo_slots"]) != self.packet_layout.method_fifo_slots:
            raise ValueError("unverified saved method FIFO layout")
        if ("NV_RAMFC_METHOD_CRC" in fields) != self.method_crc_saved:
            raise ValueError("unverified saved method CRC capability")
        required = set(self.userd.counter_fields)
        for slot in self.packet_layout.prefetched_slots:
            required.update(f"NV_PPBDMA_PB_COUNT_{name}{slot}" for name in ("DATAVAL", "LEVEL", "CONDITIONAL", "FINAL"))
        if not required <= fields.keys():
            raise ValueError("incomplete channel component definitions")


PROFILES = MappingProxyType({
    "TU106": ChannelProfile(
        chip="TU106", channel_class=0xc46f,
        source=HardwareSource("turing/tu104", "nv166", "tu102", "tu102", "gv100",
                              "TURING_CHANNEL_GPFIFO_A", "clc46f.h"),
        userd=UserdLayout("ramfc_and_runlist"), method_crc_saved=True),
    "GA106": ChannelProfile(
        chip="GA106", channel_class=0xc56f,
        source=HardwareSource("ampere/ga100", "nv176", "ga102", "ga100", "ga100",
                              "AMPERE_CHANNEL_GPFIFO_A", "clc56f.h"),
        userd=UserdLayout("runlist"), method_crc_saved=False),
    "AD103": ChannelProfile(
        chip="AD103", channel_class=0xc56f,
        source=HardwareSource("ampere/ga100", "nv193", "ga102", "ga100", "ga100",
                              "AMPERE_CHANNEL_GPFIFO_A", "clc56f.h"),
        userd=UserdLayout("runlist"), method_crc_saved=False, tags=("570.133.07",)),
})


def for_chip(chip: str, tag: str) -> ChannelProfile:
    """Exact chip and tag lookup; never infer support from a family or class ID."""
    if chip not in PROFILES:
        raise ValueError(f"channel hardware layout not verified for {chip}")
    profile = PROFILES[chip]
    if tag not in profile.tags:
        raise ValueError(f"no channel hardware definitions for {tag}")
    return profile
