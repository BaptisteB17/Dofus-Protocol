"""Unit tests for the Dofus 3 passive packet reader."""

from __future__ import annotations

import io
import json
import struct
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from packet_reader.framer import (
    DEFAULT_LAYOUT,
    FrameLayout,
    StreamFramer,
    TcpStreamReassembler,
    detect_layout,
)
from packet_reader.process_detect import DofusConnection, build_bpf_filter
from packet_reader.proto_schema import ProtoSchema
from packet_reader.proto_wire import unwrap_dofus_frame, unwrap_game_message, unwrap_login_message
from packet_reader.reader import PacketReader, main
from packet_reader.type_map import discover_builds, load_build_map, short_name


def encode_varint(n: int) -> bytes:
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_varint(field_num: int, value: int) -> bytes:
    return encode_varint((field_num << 3) | 0) + encode_varint(value)


def pb_len(field_num: int, data: bytes) -> bytes:
    return encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data


def pb_string(field_num: int, text: str) -> bytes:
    return pb_len(field_num, text.encode("utf-8"))


def build_game_frame(kind: str, type_url: str, payload: bytes = b"", uid: int = 1) -> bytes:
    any_msg = pb_string(1, type_url) + (pb_len(2, payload) if payload else b"")
    if kind == "RSP":
        inner = pb_varint(1, uid) + pb_len(2, any_msg)
        msg = pb_len(1, inner)
    elif kind == "REQ":
        inner = pb_varint(1, uid) + pb_len(2, any_msg)
        msg = pb_len(2, inner)
    elif kind == "EVT":
        inner = pb_len(1, any_msg)
        msg = pb_len(3, inner)
    else:
        raise ValueError(kind)
    return encode_varint(len(msg)) + msg


def build_login_frame(kind: str, content_field: int, payload: bytes = b"", uuid: str = "abc-123") -> bytes:
    if kind == "REQ":
        inner = pb_string(1, uuid) + pb_len(content_field, payload)
        msg = pb_len(1, inner)
    elif kind == "RSP":
        inner = pb_string(1, uuid) + pb_len(content_field, payload)
        msg = pb_len(2, inner)
    elif kind == "EVT":
        inner = pb_len(content_field, payload)
        msg = pb_len(3, inner)
    else:
        raise ValueError(kind)
    return encode_varint(len(msg)) + msg


def key_for_readable(bmap, full_name: str) -> str:
    target = bmap.prefix + full_name
    for obf_url, readable_url in bmap.obfuscated_to_readable.items():
        if readable_url == target:
            return obf_url
    raise AssertionError(f"Missing {full_name} in {bmap.build}")


class TestTypeMap(unittest.TestCase):
    def test_discover_and_resolve(self) -> None:
        builds = discover_builds()
        self.assertIn("3.8.4.9", builds)
        self.assertEqual(builds[0], "3.8.4.9")

        active, all_maps = load_build_map("auto")
        self.assertEqual(active.build, "3.8.4.9")
        self.assertGreaterEqual(len(all_maps), 3)

        chat_full = "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent"
        type_url = key_for_readable(active, chat_full)
        resolved = active.resolve(type_url)
        self.assertIsNotNone(resolved)
        assert resolved is not None
        self.assertEqual(resolved.full_name, chat_full)
        self.assertEqual(resolved.short_name, "ChatChannelMessageEvent")

    def test_short_name_nested(self) -> None:
        self.assertEqual(
            short_name(
                "com.ankama.dofus.server.game.protocol.world.event.WorldEventLadderDetailsEvent.Success"
            ),
            "WorldEventLadderDetailsEvent.Success",
        )
        self.assertEqual(
            short_name("com.ankama.dofus.server.game.protocol.GameMessage"),
            "GameMessage",
        )


class TestWireAndSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.active_map, cls.all_maps = load_build_map("3.8.4.9")
        cls.schema = ProtoSchema(cls.active_map.build_dir, type_map=cls.active_map)

    def test_schema_loads_all_builds(self) -> None:
        for bmap in self.all_maps:
            schema = ProtoSchema(bmap.build_dir, type_map=bmap)
            self.assertIn(
                "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent",
                schema.messages,
            )
            self.assertIn(
                "com.ankama.dofus.server.connection.protocol.SelectServerResponse",
                schema.messages,
            )
            self.assertIn(
                "com.ankama.dofus.server.game.protocol.chat.Channel",
                schema.enums,
            )

    def test_unwrap_and_decode_chat_event(self) -> None:
        chat_full = "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent"
        type_url = key_for_readable(self.active_map, chat_full)
        payload = (
            pb_string(2, "hello world")
            + pb_varint(3, 123456)
            + pb_string(4, "CraTest")
            + pb_varint(8, 2)  # CHANNEL_GUILD
            + pb_varint(10, 1)  # from_admin = true
            + pb_string(11, "2026-12-23T11:30:00Z")
        )
        framed = build_game_frame("EVT", type_url, payload)
        body = framed[len(encode_varint(len(framed) - 1)) :]
        pkt = unwrap_game_message(framed[1:])
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.protocol, "game")
        self.assertEqual(pkt.kind, "EVT")
        self.assertEqual(pkt.type_url, type_url)

        decoded = self.schema.decode_message(chat_full, pkt.payload)
        self.assertEqual(decoded["content"], "hello world")
        self.assertEqual(decoded["sender_character_id"], 123456)
        self.assertEqual(decoded["sender_character_name"], "CraTest")
        self.assertEqual(decoded["channel"], "CHANNEL_GUILD")
        self.assertTrue(decoded["from_admin"])
        self.assertEqual(decoded["timestamp"], "2026-12-23T11:30:00Z")
        self.assertIsNotNone(body)

    def test_unwrap_and_decode_login_message(self) -> None:
        sel_payload = pb_string(1, "tok-xyz") + pb_string(2, "10.0.0.1") + pb_varint(3, 5555)
        framed = build_login_frame("RSP", 4, pb_len(1, sel_payload), uuid="req-42")
        # Strip varint length prefix.
        pkt = unwrap_login_message(framed[1:])
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.protocol, "login")
        self.assertEqual(pkt.kind, "RSP")
        self.assertEqual(pkt.uuid, "req-42")
        self.assertEqual(pkt.login_short_name, "SelectServerResponse")
        decoded = self.schema.decode_message(pkt.login_full_name or "", pkt.payload)
        self.assertEqual(decoded["success"]["token"], "tok-xyz")
        self.assertEqual(decoded["success"]["host"], "10.0.0.1")
        self.assertEqual(decoded["success"]["ports"], [5555])

    def test_decode_signed_negative_int64_and_map(self) -> None:
        # World-event or raid map field: raid.proto RunningRaidState.variables = map<int32, int32> (field 3)
        entry = pb_varint(1, 7) + pb_varint(2, -3)
        msg_bytes = pb_len(3, entry)
        full_name = "com.ankama.dofus.server.game.protocol.raid.RunningRaidState"
        self.assertIn(full_name, self.schema.messages)
        decoded = self.schema.decode_message(full_name, msg_bytes)
        self.assertEqual(decoded["variables"]["7"], -3)


class TestFramerAndReassembly(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.map_3849, _ = load_build_map("3.8.4.9")
        cls.chat_url = key_for_readable(
            cls.map_3849,
            "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent",
        )
        cls.req_url = key_for_readable(
            cls.map_3849,
            "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageRequest",
        )

    def test_fragmented_and_coalesced_frames(self) -> None:
        f1 = build_game_frame("REQ", self.req_url, pb_string(2, "hi"), uid=10)
        f2 = build_game_frame("EVT", self.chat_url, pb_string(2, "yo" * 80))
        combined = f1 + f2

        framer = StreamFramer()
        out = []
        # Feed 5 bytes at a time to simulate arbitrary TCP segmentation.
        for i in range(0, len(combined), 5):
            out.extend(framer.feed(combined[i : i + 5]))

        self.assertEqual(len(out), 2)
        self.assertEqual(out[0][1].kind, "REQ")
        self.assertEqual(out[0][1].uid, 10)
        self.assertEqual(out[1][1].kind, "EVT")
        self.assertEqual(out[1][1].type_url, self.chat_url)

    def test_midstream_resync(self) -> None:
        garbage_tail = b"\xff\xfe\x12\x34partial-frame-bytes-from-before-capture"
        f1 = build_game_frame("EVT", self.chat_url, pb_string(2, "after sync"))
        f2 = build_game_frame("RSP", self.req_url, b"", uid=99)

        framer = StreamFramer()
        out = framer.feed(garbage_tail + f1 + f2)
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0][1].type_url, self.chat_url)
        self.assertEqual(out[1][1].uid, 99)

    def test_tcp_out_of_order_and_retransmit(self) -> None:
        f1 = build_game_frame("REQ", self.req_url, pb_string(2, "one"), uid=1)
        f2 = build_game_frame("EVT", self.chat_url, pb_string(2, "two"))
        stream = f1 + f2
        mid = len(f1) + 4

        reasm = TcpStreamReassembler()
        # First segment starts at seq 1000.
        out1 = reasm.feed_segment(1000, stream[:10])
        # Send third segment before second (out-of-order).
        out2 = reasm.feed_segment(1000 + mid, stream[mid:])
        # Retransmit first segment (should be ignored).
        out3 = reasm.feed_segment(1000, stream[:10])
        # Send missing middle segment (partially overlapping first).
        out4 = reasm.feed_segment(1000 + 6, stream[6:mid])

        total = out1 + out2 + out3 + out4
        self.assertEqual(len(total), 2)
        self.assertEqual(total[0][1].uid, 1)
        self.assertEqual(total[1][1].type_url, self.chat_url)

    def test_detect_layout_varint_and_u16be(self) -> None:
        frames = [
            build_game_frame("EVT", self.chat_url, pb_string(2, f"msg-{i}"))
            for i in range(4)
        ]
        self.assertEqual(detect_layout(b"".join(frames)), DEFAULT_LAYOUT)

        # Build u16be framed stream.
        u16_chunks = []
        for f in frames:
            body_len = len(f) - 1
            body = f[1:]
            u16_chunks.append(struct.pack(">H", body_len) + body)
        self.assertEqual(detect_layout(b"".join(u16_chunks)), FrameLayout("u16be", False, 0))


class TestPacketReaderOutputAndAutoSwitch(unittest.TestCase):
    def test_auto_switches_build_on_3848_key_and_outputs_json(self) -> None:
        map_3849, all_maps = load_build_map("3.8.4.9")
        map_3848, _ = load_build_map("3.8.4.8")
        chat_full = "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent"
        url_3848 = key_for_readable(map_3848, chat_full)
        self.assertNotEqual(url_3848, key_for_readable(map_3849, chat_full))

        frame = build_game_frame("EVT", url_3848, pb_string(2, "switch test"))
        reader = PacketReader(
            active_map=map_3849,
            all_maps=all_maps,
            auto_build=True,
            decode_payload=True,
            json_output=True,
            use_color=False,
        )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            reader.handle_tcp_segment(
                1700000000.5,
                "172.65.240.1",
                5555,
                "192.168.1.20",
                54321,
                100,
                frame,
            )

        self.assertEqual(reader.active_map.build, "3.8.4.8")
        self.assertIn("switching", stderr.getvalue())
        rec = json.loads(stdout.getvalue().strip())
        self.assertEqual(rec["direction"], "S->C")
        self.assertEqual(rec["kind"], "EVT")
        self.assertEqual(rec["name"], "ChatChannelMessageEvent")
        self.assertEqual(rec["data"]["content"], "switch test")

    def test_bpf_filter_builder(self) -> None:
        self.assertEqual(build_bpf_filter([], [5555]), "tcp port 5555")
        conns = [
            DofusConnection(123, "Dofus.exe", "192.168.1.5", 50000, "172.65.240.10", 5555),
        ]
        self.assertEqual(
            build_bpf_filter(conns, [5555]),
            "(host 172.65.240.10 and tcp port 5555)",
        )

    def test_list_builds_cli(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--list-builds"])
        self.assertEqual(code, 0)
        self.assertIn("3.8.4.9", stdout.getvalue())


class TestWebUI(unittest.TestCase):
    def test_store_and_http_endpoints(self) -> None:
        import urllib.request
        from packet_reader.web_ui import PacketStore, WebUIServer

        map_3849, all_maps = load_build_map("3.8.4.9")
        chat_full = "com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent"
        url_3849 = key_for_readable(map_3849, chat_full)
        frame = build_game_frame("EVT", url_3849, pb_string(2, "ui test"))

        store = PacketStore(max_packets=100)
        store.update_meta(status="running", mode="live", build="3.8.4.9")
        reader = PacketReader(
            active_map=map_3849,
            all_maps=all_maps,
            decode_payload=True,
            on_packet=store.add,
            include_raw_hex=True,
            quiet=True,
        )
        reader.handle_tcp_segment(
            1700000001.25, "172.65.240.1", 5555, "192.168.1.20", 54321, 1, frame
        )

        server = WebUIServer(store, host="127.0.0.1", port=0)
        url = server.start(open_browser=False)
        try:
            # Index HTML
            with urllib.request.urlopen(url, timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertIn("Packet Inspector", html)

            # Packet list omits raw hex
            with urllib.request.urlopen(url + "api/packets", timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(data["packets"]), 1)
                self.assertEqual(data["packets"][0]["name"], "ChatChannelMessageEvent")
                self.assertEqual(data["packets"][0]["data"]["content"], "ui test")
                self.assertNotIn("frame_hex", data["packets"][0])
                self.assertEqual(data["stats"]["total"], 1)

            # Single packet includes full hex
            with urllib.request.urlopen(url + "api/packets/1", timeout=5) as resp:
                detail = json.loads(resp.read().decode("utf-8"))
                self.assertIn("payload_hex", detail)
                self.assertIn("frame_hex", detail)
                self.assertTrue(len(detail["frame_hex"]) > 0)

            # Export JSONL
            with urllib.request.urlopen(url + "api/export?format=jsonl", timeout=5) as resp:
                lines = [ln for ln in resp.read().decode("utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(lines), 1)
                self.assertEqual(json.loads(lines[0])["name"], "ChatChannelMessageEvent")

            # Clear buffer
            req = urllib.request.Request(url + "api/clear", method="POST", data=b"")
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])
            with urllib.request.urlopen(url + "api/packets", timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(data["packets"]), 0)
        finally:
            server.stop()

    def test_store_ring_buffer_eviction(self) -> None:
        from packet_reader.web_ui import PacketStore

        store = PacketStore(max_packets=100)
        for i in range(150):
            store.add({"name": f"Pkt{i}", "kind": "EVT", "direction": "S->C", "size": 10})
        data = store.get_packets()
        self.assertEqual(len(data["packets"]), 100)
        self.assertEqual(data["packets"][0]["id"], 51)
        self.assertIsNone(store.get_packet(1))
        self.assertIsNotNone(store.get_packet(150))


if __name__ == "__main__":
    unittest.main()
