"""Read-only S19 / Intel HEX + A2L plugin subpackage for folio.

This package exposes the duck-typed ``S19FolioPlugin`` class and the
``create_plugin`` entry-point factory registered under
``[project.entry-points."folio.plugins"]`` without importing ``folio``,
``textual``, or ``s19_app.tui``.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rich.text import Text

from .dossier import is_supported_image_path, render_dossier_for_path
from .engine import SUPPORTED_IMAGE_EXTENSIONS

PLUGIN_API_VERSION: int = 1
PLUGIN_ID: str = "s19"
PLUGIN_LABEL: str = "S19 Inspector"
PLUGIN_EXTENSIONS: tuple[str, ...] = SUPPORTED_IMAGE_EXTENSIONS

__all__ = [
    "PLUGIN_API_VERSION",
    "PLUGIN_ID",
    "PLUGIN_LABEL",
    "PLUGIN_EXTENSIONS",
    "S19FolioPlugin",
    "create_plugin",
]


class S19FolioPlugin:
    """
    Summary:
        Duck-typed ``folio`` plugin v1 exposing lexical matching, compact
        host-themed Dossier previews, and the interactive screen hook for
        Motorola S19 and Intel HEX firmware images.

    Args:
        None: Instantiated with no required arguments.

    Returns:
        S19FolioPlugin: Plugin instance carrying v1 metadata attributes
            (``api_version``, ``id``, ``label``, ``extensions``) and the
            ``matches``, ``render_dossier``, and ``open_screen`` methods.

    Raises:
        None: All plugin entry methods degrade cleanly without raising on
            unsupported or malformed host inputs.

    Data Flow:
        - ``matches(path)`` performs a pure lexical check via
          ``is_supported_image_path``.
        - ``render_dossier(path, width, pal)`` delegates to
          ``render_dossier_for_path`` without mutating ``pal``.
        - ``open_screen(path, pal)`` gates lexically via
          ``is_supported_image_path(path)``, returning ``None`` without
          importing ``textual``, ``s19_app.tui``, or ``folio`` on unsupported
          or invalid inputs, and lazily imports and returns
          :class:`S19InspectorScreen` for lexically supported firmware paths
          without mutating ``pal``.

    Dependencies:
        Uses:
            - ``is_supported_image_path``, ``render_dossier_for_path``
            - ``SUPPORTED_IMAGE_EXTENSIONS``
        Used by:
            - ``create_plugin``
            - ``folio`` plugin discovery via ``folio.plugins`` entry point

    Example:
        >>> plugin = S19FolioPlugin()
        >>> (plugin.api_version, plugin.id, plugin.label)
        (1, 's19', 'S19 Inspector')
    """

    api_version: int = PLUGIN_API_VERSION
    id: str = PLUGIN_ID
    label: str = PLUGIN_LABEL
    extensions: tuple[str, ...] = PLUGIN_EXTENSIONS

    def matches(self, path: Path) -> bool:
        """
        Summary:
            Return whether ``path`` matches a supported S19 or Intel HEX
            filename extension using a pure lexical check with zero filesystem
            I/O.

        Args:
            path (Path): Candidate local file path supplied by ``folio``.

        Returns:
            bool: Strict ``bool`` ``True`` for a ``Path`` without embedded NUL
                bytes whose extension matches ``PLUGIN_EXTENSIONS`` (any case);
                ``False`` otherwise.

        Raises:
            None: Non-``Path`` values, NUL paths, and hostile ``Path``
                subclasses return ``False`` cleanly.

        Data Flow:
            - Delegate directly to ``is_supported_image_path(path)``.

        Dependencies:
            Uses:
                - ``is_supported_image_path``
            Used by:
                - ``folio`` plugin routing

        Example:
            >>> S19FolioPlugin().matches(Path("ecu.S19"))
            True
        """
        return is_supported_image_path(path)

    def render_dossier(
        self,
        path: Path,
        width: int,
        pal: Mapping[str, str],
    ) -> Text | None:
        """
        Summary:
            Render a compact, host-themed, width-bounded Rich ``Text`` Dossier
            preview for a supported S19 or Intel HEX file without mutating
            ``pal``.

        Args:
            path (Path): Candidate local firmware image path.
            width (int): Display cell width ceiling requested by ``folio``.
            pal (Mapping[str, str]): Host theme palette mapping (read-only).

        Returns:
            Text | None: Rich ``Text(no_wrap=True)`` preview or sanitized
                oversize/error notice for supported paths, or ``None`` for
                unsupported or invalid paths.

        Raises:
            None: All load, size-cap, and path validation errors return ``None``
                or a sanitized notice without raising.

        Data Flow:
            - Delegate directly to ``render_dossier_for_path(path, width, pal)``.

        Dependencies:
            Uses:
                - ``render_dossier_for_path``
            Used by:
                - ``folio`` Dossier preview pipeline

        Example:
            >>> S19FolioPlugin().render_dossier(Path("notes.bin"), 48, {}) is None
            True
        """
        return render_dossier_for_path(path, width, pal)

    def open_screen(self, path: Path, pal: Mapping[str, str]) -> Any:
        """
        Summary:
            Lazily construct and return the interactive read-only
            :class:`S19InspectorScreen` modal for lexically supported S19 or
            Intel HEX firmware paths without mutating ``pal`` or importing
            ``folio``.

        Args:
            path (Path): Selected firmware image path supplied by ``folio``.
            pal (Mapping[str, str]): Host theme palette mapping (read-only).

        Returns:
            Any: ``S19InspectorScreen`` modal instance for any lexically
                supported firmware ``Path`` (including missing files, which
                render a sanitized load-error notice inside the modal), or
                ``None`` for non-``Path``, embedded-NUL, empty-suffix, or
                unsupported paths.

        Raises:
            None: Unsupported or malformed path inputs return ``None`` cleanly
                without raising or importing ``textual``, ``s19_app.tui``, or
                ``folio``.

        Data Flow:
            - Gate purely lexically via ``is_supported_image_path(path)`` and
              return ``None`` immediately on non-matching or invalid inputs.
            - Lazily import ``S19InspectorScreen`` from ``.screen`` only after
              the lexical check passes.
            - Return ``S19InspectorScreen(path=path, pal=pal)`` without
              mutating ``pal``.

        Dependencies:
            Uses:
                - ``is_supported_image_path``
                - ``s19_app.folio_plugin.screen.S19InspectorScreen`` (lazy)
            Used by:
                - ``folio`` interactive plugin screen launcher

        Example:
            >>> S19FolioPlugin().open_screen(Path("fw.bin"), {}) is None
            True
        """
        if not is_supported_image_path(path):
            return None
        from .screen import S19InspectorScreen

        return S19InspectorScreen(path=path, pal=pal)


def create_plugin() -> S19FolioPlugin:
    """
    Summary:
        Entry-point factory registered under
        ``[project.entry-points."folio.plugins"]`` returning a fresh
        :class:`S19FolioPlugin` instance without importing ``folio`` or
        ``textual``.

    Args:
        None.

    Returns:
        S19FolioPlugin: New v1 plugin instance for S19 / Intel HEX inspection.

    Raises:
        None.

    Data Flow:
        - Construct and return ``S19FolioPlugin()``.

    Dependencies:
        Uses:
            - ``S19FolioPlugin``
        Used by:
            - ``importlib.metadata.entry_points(group="folio.plugins")``

    Example:
        >>> plugin = create_plugin()
        >>> (plugin.api_version, plugin.id, plugin.label)
        (1, 's19', 'S19 Inspector')
    """
    return S19FolioPlugin()
