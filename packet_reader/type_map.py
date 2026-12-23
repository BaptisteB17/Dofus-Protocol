"""Build discovery and obfuscated <-> readable type URL mapping."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def _version_key(name: str) -> Tuple[int, ...]:
    parts: List[int] = []
    for piece in name.split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            parts.append(-1)
    return tuple(parts)


def default_repo_root() -> Path:
    """Return the repository root (parent of packet_reader/)."""
    return Path(__file__).resolve().parent.parent


def discover_builds(repo_root: Optional[Path] = None) -> List[str]:
    """Return available build folder names sorted newest-first."""
    root = repo_root or default_repo_root()
    builds: List[str] = []
    for entry in root.iterdir():
        if entry.is_dir() and (entry / "type-urls.json").is_file():
            builds.append(entry.name)
    builds.sort(key=_version_key, reverse=True)
    return builds


def short_name(full_name: str) -> str:
    """Extract the readable message name from a full protobuf type name.

    Preserves enclosing message names for nested types:
    - ``com.ankama.dofus.server.game.protocol.chat.ChatChannelMessageEvent`` -> ``ChatChannelMessageEvent``
    - ``com.ankama.dofus.server.game.protocol.world.event.WorldEventLadderDetailsEvent.Success`` -> ``WorldEventLadderDetailsEvent.Success``
    """
    parts = full_name.split(".")
    for idx, part in enumerate(parts):
        if part and part[0].isupper():
            return ".".join(parts[idx:])
    return parts[-1] if parts else full_name


@dataclass
class ResolvedType:
    type_url: str
    obfuscated_key: str
    full_name: str
    short_name: str
    build: str
    known: bool


class BuildTypeMap:
    """Bidirectional lookup table loaded from a build's ``type-urls.json``."""

    def __init__(self, build_dir: Path) -> None:
        self.build_dir = build_dir
        type_urls_path = build_dir / "type-urls.json"
        data = json.loads(type_urls_path.read_text(encoding="utf-8"))
        self.build: str = str(data.get("build", build_dir.name))
        self.prefix: str = str(data.get("typeUrlPrefix", "type.ankama.com/"))
        self.obfuscated_to_readable: Dict[str, str] = dict(
            data.get("obfuscatedToReadable", {})
        )
        # Also index by bare short key (after the last '/') for robustness.
        self._key_to_readable: Dict[str, str] = {}
        for obf_url, readable_url in self.obfuscated_to_readable.items():
            key = obf_url.rsplit("/", 1)[-1]
            self._key_to_readable[key] = self._strip_prefix(readable_url)

    def _strip_prefix(self, url: str) -> str:
        if url.startswith(self.prefix):
            return url[len(self.prefix) :]
        if "/" in url:
            return url.rsplit("/", 1)[-1]
        return url

    def resolve(self, type_url: str) -> Optional[ResolvedType]:
        """Resolve an obfuscated type URL (or bare key) to a readable name."""
        if not type_url:
            return None
        key = type_url.rsplit("/", 1)[-1]
        readable_url = self.obfuscated_to_readable.get(type_url)
        if readable_url is not None:
            full = self._strip_prefix(readable_url)
            return ResolvedType(
                type_url=type_url,
                obfuscated_key=key,
                full_name=full,
                short_name=short_name(full),
                build=self.build,
                known=True,
            )
        full = self._key_to_readable.get(key)
        if full is not None:
            return ResolvedType(
                type_url=type_url,
                obfuscated_key=key,
                full_name=full,
                short_name=short_name(full),
                build=self.build,
                known=True,
            )
        # Already unobfuscated? (e.g. com.ankama.dofus...)
        if "." in key and key.startswith("com.ankama."):
            return ResolvedType(
                type_url=type_url,
                obfuscated_key=key,
                full_name=key,
                short_name=short_name(key),
                build=self.build,
                known=True,
            )
        return None

    def __len__(self) -> int:
        return len(self.obfuscated_to_readable)


def load_build_map(
    build: str = "auto", repo_root: Optional[Path] = None
) -> Tuple[BuildTypeMap, List[BuildTypeMap]]:
    """Load the active build map and return ``(active_map, all_maps)``."""
    root = repo_root or default_repo_root()
    builds = discover_builds(root)
    if not builds:
        raise FileNotFoundError(f"No build folders with type-urls.json found in {root}")
    all_maps = [BuildTypeMap(root / b) for b in builds]
    if build == "auto":
        return all_maps[0], all_maps
    for bmap in all_maps:
        if bmap.build == build or bmap.build_dir.name == build:
            return bmap, all_maps
    available = ", ".join(builds)
    raise ValueError(f"Unknown build {build!r}. Available builds: {available}")
